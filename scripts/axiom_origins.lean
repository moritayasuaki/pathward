-- The Makefile supplies the imports from the generated Audit.lean.
-- A theorem can inherit axioms from constants in its elaborated type,
-- including instances and definitions. Report any additional dependencies.
open Lean in
run_meta do
  let env ← getEnv
  let audit ← IO.FS.readFile "Audit.lean"
  let mut cache : Std.HashMap Name (Array Name) := {}
  let mut checked := 0
  let mut independent := 0
  let mut extra := 0
  for line in audit.splitOn "\n" do
    let ["#print", "axioms", declName] := line.splitOn " " | continue
    let n := declName.toName
    let some info := env.find? n | throwError "Missing declaration {n}"
    let mut inherited : Array Name := #[]
    for k in info.type.getUsedConstants do
      unless cache.contains k do
        cache := cache.insert k (← collectAxioms k)
      for dep in cache[k]! do
        unless inherited.contains dep do inherited := inherited.push dep
    let all ← collectAxioms n
    let added := all.filter (!inherited.contains ·)
    checked := checked + 1
    if all.isEmpty then independent := independent + 1
    unless added.isEmpty do
      extra := extra + 1
      IO.println s!"{n} adds {added}"
  if checked == 0 then throwError "No declarations in Audit.lean"
  IO.println s!"Checked {checked} declarations, {independent} axiom-free, {extra} with proof-only dependencies."
