// Executable-resolution decisions for Panel.qml, kept out of the QML so the
// test suite can execute them in a real JS engine instead of reading them as
// source text.
//
// Quickshell's Process does not emit `exited` when QProcess reports
// FailedToStart — a missing or non-executable command only flips `running`
// back to false. So "did it exit?" is the signal that separates "the program
// ran" from "the program could not be started", and an exit *code* (127/126)
// is never delivered in the failure case we care about. Equally: a process
// that really started and exited non-zero has answered, and must never be
// treated as a reason to try a different executable.
//
// Two Process objects (summary and check) share one candidate list, so every
// function here is written to be safe when both are in flight at once.

// Called when `running` has just gone false.
//   sawExit === true  -> the process really ran; whatever it returned stands.
//   sawExit === false -> FailedToStart: this candidate is not launchable.
function decideOnStopped(index, count, sawExit) {
  if (sawExit)
    return { action: "done", index: index }
  if (index < count - 1)
    return { action: "retry", index: index + 1 }
  return { action: "fail", index: index }
}

// Compare-and-set for the shared candidate index. Both processes can discover
// the same candidate is unlaunchable; advancing once per discovery would skip
// the next candidate entirely. Returns the index to keep.
function advanceFrom(currentIndex, fromIndex, count) {
  if (fromIndex !== currentIndex)
    return currentIndex          // somebody already moved past this candidate
  if (fromIndex >= count - 1)
    return currentIndex          // nothing left to try
  return fromIndex + 1
}

// A relaunch is deferred out of the `running` signal handler, so by the time it
// fires the world may have moved on. Drop it if this attempt has been
// superseded (token bumped by a newer attempt) or if the Process is running
// again — relaunching a running Process is how duplicate launches get queued.
function deferredRetryIsStale(queuedToken, currentToken, isRunning) {
  return queuedToken !== currentToken || isRunning === true
}

// The state an attempt begins with, applied immediately BEFORE `running = true`.
//
// This cannot be done from an `onRunningChanged` handler. QProcess does not
// emit running=true for FailedToStart, so on exactly the attempts that need the
// reset — the ones that never start — the handler never runs. The second
// candidate would then be judged against the first candidate's recorded index,
// `decideOnStopped` would answer "retry" again, and the deferred relaunch would
// re-queue the same candidate forever instead of exhausting the list.
function beginAttempt(index, token) {
  return { launchIndex: index, sawExit: false, token: token + 1 }
}
