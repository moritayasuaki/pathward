//! Bounded filesystem workers, independent of all three transport executors.
//! Jobs own their descriptors and any compression workspace until completion.
//! Dropping a request cancels queued work. A kernel call in progress may finish
//! after cancellation, but no worker owns a client or sends a response.
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender},
    },
    time::Instant,
};

type Job = Box<dyn FnOnce() + Send>;
// The HTTP/3 soak with renewal, monitoring and publication can already
// use 30 threads before the first file open. Keep the process within 32.
const WORKERS: usize = 2;
const CAPACITY: usize = 256;
const BATCH: usize = 64 * 1024;
// One current block, at most one read-ahead and one multiplexed transfer chunk.
pub fn storage(count: u64) -> u64 {
    count.min((BATCH * 2) as u64) + count.min(crate::delivery::FILE_CHUNK as u64)
}

fn workers() -> io::Result<&'static SyncSender<Job>> {
    static POOL: OnceLock<io::Result<SyncSender<Job>>> = OnceLock::new();
    POOL.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<Job>(CAPACITY);
        let rx = Arc::new(Mutex::new(rx));
        for index in 0..WORKERS {
            let rx = rx.clone();
            std::thread::Builder::new()
                .name(format!("pathward-file-{index}"))
                .spawn(move || {
                    loop {
                        // Release the receiver lock before running any job.
                        let Some(job) = rx.lock().ok().and_then(|q| q.recv().ok()) else {
                            return;
                        };
                        job();
                    }
                })?;
        }
        Ok(tx)
    })
    .as_ref()
    .map_err(|_| io::Error::other("filesystem workers unavailable"))
}

pub struct Task<T> {
    result: Receiver<io::Result<T>>,
    cancelled: Arc<AtomicBool>,
    deadline: Instant,
}

impl<T> Drop for Task<T> {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
    }
}

impl<T: Send + 'static> Task<T> {
    pub fn start(
        deadline: Instant,
        op: impl FnOnce() -> io::Result<T> + Send + 'static,
    ) -> io::Result<Self> {
        Self::enqueue(workers()?, deadline, op)
    }

    fn enqueue(
        queue: &SyncSender<Job>,
        deadline: Instant,
        op: impl FnOnce() -> io::Result<T> + Send + 'static,
    ) -> io::Result<Self> {
        crate::http::remaining(deadline)?;
        let cancelled = Arc::new(AtomicBool::new(false));
        let stop = cancelled.clone();
        let (tx, result) = mpsc::sync_channel(1);
        queue
            .try_send(Box::new(move || {
                if !stop.load(Ordering::Acquire) && Instant::now() < deadline {
                    let _ = tx.try_send(op());
                }
            }))
            .map_err(|_| io::Error::other("filesystem queue unavailable"))?;
        Ok(Self {
            result,
            cancelled,
            deadline,
        })
    }

    fn poll(&self) -> io::Result<Option<T>> {
        crate::http::remaining(self.deadline)?;
        match self.result.try_recv() {
            Ok(value) => value.map(Some),
            Err(mpsc::TryRecvError::Empty) => Ok(None),
            Err(mpsc::TryRecvError::Disconnected) => {
                Err(io::Error::other("filesystem job stopped"))
            }
        }
    }

    pub async fn wait(self) -> io::Result<T> {
        loop {
            if let Some(value) = self.poll()? {
                return Ok(value);
            }
            crate::async_http::pause().await;
        }
    }
}

type Block = (File, Vec<u8>);

pub struct Reader {
    pending: Option<Task<Block>>,
    reservation: Option<Arc<crate::delivery::Lease>>,
    unscheduled: u64,
    bytes: Vec<u8>,
    at: usize,
    deadline: Instant,
}
impl Reader {
    pub fn new(
        file: File,
        start: u64,
        count: u64,
        deadline: Instant,
        lease: Option<crate::delivery::Lease>,
    ) -> io::Result<Self> {
        let mut reader = Self {
            pending: None,
            reservation: lease.map(Arc::new),
            unscheduled: count,
            bytes: Vec::new(),
            at: 0,
            deadline,
        };
        reader.schedule(file, start)?;
        Ok(reader)
    }

    fn schedule(&mut self, mut file: File, start: u64) -> io::Result<()> {
        let size = self.unscheduled.min(BATCH as u64);
        if size > 0 {
            let reservation = self.reservation.clone();
            self.pending = Some(Task::start(self.deadline, move || {
                // If the reader is cancelled, retain credit until this read completes.
                let _reservation = reservation;
                if start != 0 {
                    file.seek(SeekFrom::Start(start))?;
                }
                let mut bytes = vec![0; size as usize];
                file.read_exact(&mut bytes)?;
                Ok((file, bytes))
            })?);
            self.unscheduled -= size;
        }
        Ok(())
    }

    pub fn active(&self) -> bool {
        self.at < self.bytes.len() || self.pending.is_some()
    }

    pub fn ready(&mut self) -> io::Result<bool> {
        crate::http::remaining(self.deadline)?;
        if self.at == self.bytes.len()
            && let Some(task) = &self.pending
        {
            let Some((file, bytes)) = task.poll()? else {
                return Ok(false);
            };
            self.pending = None;
            self.bytes = bytes;
            self.at = 0;
            self.schedule(file, 0)?;
        }
        Ok(true)
    }

    pub fn chunk(&self) -> &[u8] {
        let end = self.bytes.len().min(self.at + crate::delivery::FILE_CHUNK);
        &self.bytes[self.at..end]
    }

    pub fn advance(&mut self, count: usize) {
        self.at += count;
    }

    pub async fn next(&mut self) -> io::Result<Option<Vec<u8>>> {
        if !self.active() {
            return Ok(None);
        }
        while !self.ready()? {
            crate::async_http::pause().await;
        }
        let bytes = self.chunk().to_vec();
        self.advance(bytes.len());
        Ok(Some(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn saturated_cancelled_and_expired_jobs_never_run_inline() {
        let (tx, rx) = mpsc::sync_channel(1);
        let deadline = Instant::now() + Duration::from_secs(2);
        let job = Task::<()>::enqueue(&tx, deadline, || panic!("ran after cancellation")).unwrap();
        assert!(job.poll().unwrap().is_none());
        assert!(Task::<()>::enqueue(&tx, deadline, || panic!("ran inline")).is_err());
        drop(job);
        rx.try_recv().unwrap()();
        assert!(Task::<()>::enqueue(&tx, Instant::now(), || panic!("expired")).is_err());
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn blocked_read_does_not_stall_other_files_or_caller() {
        let deadline = Instant::now() + Duration::from_secs(5);
        let (tx, rx) = mpsc::channel();
        let blocker = Task::start(deadline, move || {
            rx.recv_timeout(Duration::from_secs(6))
                .map_err(io::Error::other)
        })
        .unwrap();
        let next = Task::start(deadline, || Ok(5)).unwrap();
        assert_eq!(futures_lite::future::block_on(next.wait()).unwrap(), 5);
        assert!(blocker.poll().unwrap().is_none());
        tx.send(()).unwrap();
        futures_lite::future::block_on(blocker.wait()).unwrap();
    }

    #[test]
    fn cancelled_read_keeps_reserved_storage_until_worker_finishes() {
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;

        let budget = crate::delivery::Budget::default();
        let peer = "127.0.0.1".parse().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let max = 192 * 1024 * 1024;
        let lease = budget.reserve(peer, storage(1), false).unwrap();
        let (reader, writer) = UnixStream::pair().unwrap();
        reader
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut pending = Reader::new(
            File::from(OwnedFd::from(reader)),
            0,
            1,
            deadline,
            Some(lease),
        )
        .unwrap();
        assert!(!pending.ready().unwrap());
        assert!(budget.reserve(peer, max, false).is_none());
        drop(pending);
        // A queued cancellation may have released credit already. A worker in
        // read_exact must release it when the writer closes and EOF arrives.
        drop(writer);
        loop {
            if budget.reserve(peer, max, false).is_some() {
                break;
            }
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
    }

    #[test]
    fn ranged_read_ahead_preserves_offsets_partial_writes_and_eof() {
        let deadline = Instant::now() + Duration::from_secs(10);
        let path = std::env::current_exe().unwrap();
        let file = File::open(&path).unwrap();
        let length = file.metadata().unwrap().len();
        let count = length.min(2 * BATCH as u64 + 137) - 33;
        let mut expected = vec![0; count as usize];
        let mut source = File::open(&path).unwrap();
        source.seek(SeekFrom::Start(33)).unwrap();
        source.read_exact(&mut expected).unwrap();
        let mut reader = Reader::new(file, 33, count, deadline, None).unwrap();
        let mut bytes = Vec::new();
        while reader.active() {
            if reader.ready().unwrap() {
                let n = reader.chunk().len().min(637);
                bytes.extend_from_slice(&reader.chunk()[..n]);
                reader.advance(n);
            } else {
                std::thread::yield_now();
            }
        }
        assert_eq!(bytes, expected);
        let mut short = Reader::new(File::open(path).unwrap(), length, 1, deadline, None).unwrap();
        assert_eq!(
            futures_lite::future::block_on(short.next())
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
}
