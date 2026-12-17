//! Best-effort observation of a single pinned Quinn event before Incoming.
//! The endpoint stats do not expose this reason. Never use it for admission.
use crate::observe::Observability;
use std::{
    fmt,
    sync::{Arc, atomic::Ordering},
};
use tracing_core::{
    Dispatch, Event, Level, LevelFilter, Metadata, Subscriber, dispatcher, field, span,
};

// The dedicated QUIC worker is a single-thread runtime. Do not replace the
// application-wide subscriber or install anything on unrelated workers.
pub(super) fn observe_invalid_tokens(observe: &Arc<Observability>) -> dispatcher::DefaultGuard {
    dispatcher::set_default(&Dispatch::new(InvalidTokens(Arc::clone(observe))))
}

struct InvalidTokens(Arc<Observability>);

impl Subscriber for InvalidTokens {
    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::DEBUG)
    }
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        // quinn-proto 0.11.19, InvalidRetryTokenError. Recheck the source
        // on dependency updates. Other debug fields can contain peer data.
        metadata.is_event()
            && *metadata.level() == Level::DEBUG
            && metadata.target() == "quinn_proto::endpoint"
            && metadata.module_path() == Some("quinn_proto::endpoint")
            && metadata.line() == Some(513)
            && metadata
                .file()
                .is_some_and(|file| file.ends_with("/src/endpoint.rs"))
            && metadata.fields().len() == 1
            && metadata.fields().field("message").is_some()
    }
    fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }
    fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
    fn enter(&self, _: &span::Id) {}
    fn exit(&self, _: &span::Id) {}
    fn event(&self, event: &Event<'_>) {
        // Interest can be shared with other subscribers, so check again.
        if self.enabled(event.metadata()) {
            let mut message = Message(false);
            event.record(&mut message);
            if message.0 {
                self.0
                    .quic_invalid_token_observed
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

// tracing wraps even a static message in fmt::Arguments via record_debug.
// Match in place without allocating a string, retaining or logging any bytes.
struct Literal(&'static str);

impl fmt::Write for Literal {
    fn write_str(&mut self, fragment: &str) -> fmt::Result {
        self.0 = self.0.strip_prefix(fragment).ok_or(fmt::Error)?;
        Ok(())
    }
}

struct Message(bool);

impl field::Visit for Message {
    fn record_debug(&mut self, key: &field::Field, value: &dyn fmt::Debug) {
        let mut expected = Literal("rejecting invalid retry token");
        self.0 = key.name() == "message"
            && fmt::write(&mut expected, format_args!("{value:?}")).is_ok()
            && expected.0.is_empty();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing_core::{callsite, metadata::Kind};

    #[test]
    fn only_the_pinned_retry_callsite_and_exact_literal_count() {
        static SITE: callsite::DefaultCallsite = callsite::DefaultCallsite::new(&MATCH);
        const fn metadata(line: u32) -> Metadata<'static> {
            Metadata::new(
                "test",
                "quinn_proto::endpoint",
                Level::DEBUG,
                Some("quinn-proto/src/endpoint.rs"),
                Some(line),
                Some("quinn_proto::endpoint"),
                field::FieldSet::new(&["message"], callsite::Identifier(&SITE)),
                Kind::EVENT,
            )
        }
        static MATCH: Metadata<'static> = metadata(513);
        static OTHER: Metadata<'static> = metadata(514);
        struct NeverFormat;
        impl fmt::Debug for NeverFormat {
            fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
                panic!("unrelated event read");
            }
        }
        let counter = InvalidTokens(Arc::new(Observability::default()));
        let send = |site: &'static Metadata<'static>, value: &dyn field::Value| {
            counter.event(&Event::new(
                site,
                &site.fields().value_set_all(&[Some(value)]),
            ));
        };
        send(&OTHER, &field::debug(NeverFormat));
        send(&OTHER, &format_args!("rejecting invalid retry token"));
        send(&MATCH, &format_args!("rejecting invalid retry"));
        send(&MATCH, &format_args!("rejecting invalid retry token extra"));
        assert_eq!(
            counter
                .0
                .quic_invalid_token_observed
                .load(Ordering::Relaxed),
            0
        );
        send(&MATCH, &format_args!("rejecting invalid retry token"));
        assert_eq!(
            counter
                .0
                .quic_invalid_token_observed
                .load(Ordering::Relaxed),
            1
        );
    }
}
