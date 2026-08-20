import QtQuick
import Quickshell
import Quickshell.Io
import "ExeFallback.js" as ExeFallback
import qs.Commons
import qs.Ui

// Extension Guard panel: what the guard knows about the plugins on this
// machine. Deliberately read-only apart from "Check now" — reviewing and
// adopting an update stay terminal commands, because a one-click adopt from a
// bar popup is precisely the rubber stamp the guard exists to prevent.
Panel {
  id: root
  moduleName: "io.github.vltic.guard"

  property var anchorItem: null
  property var hostWidget: null

  readonly property color fg: bar ? bar.foreground : Color.foreground
  readonly property color dim: Qt.darker(fg, 1.55)
  readonly property color urgent: bar && bar.urgent !== undefined ? bar.urgent : Color.urgent
  readonly property string fontFamily: bar ? bar.fontFamily : Style.font.family
  readonly property string icon: "󰒃"

  function alpha(c, a) { return Qt.rgba(c.r, c.g, c.b, a) }

  readonly property int refreshSeconds:
    Math.max(15, Math.min(3600, Number(setting("refreshSeconds", 60)) || 60))

  // ---- state fed by `omarchy-guard summary` --------------------------------
  property var managed: []
  property var unmanaged: []
  property int driftCount: 0
  property int updateCount: 0
  property string lastCheck: ""
  property string omarchyVersion: ""
  property bool timerActive: false
  property bool loaded: false
  property string loadError: ""
  property bool checking: false
  property bool checkPending: false
  property string checkError: ""

  // ---- locating the guard executable ---------------------------------------
  // Marketplace installs clone the whole repo into the plugin directory, so the
  // CLI sits one level above this file; a manual install copies only the
  // manifest, these QML files and the ExeFallback.js helper, and the CLI is
  // wherever `setup-cli` linked it. Try bundled first, fall back to the user
  // link, and remember whichever actually launched — never a shell string, so a
  // path with spaces (or any other metacharacter) stays one argv element.
  function urlToPath(u) {
    var s = String(u)
    if (s.indexOf("file://") === 0) s = s.substring(7)
    // Qt percent-encodes the URL; a plugin directory containing spaces would
    // otherwise arrive as "%20" and fail to execute.
    try { return decodeURIComponent(s) } catch (e) { return s }
  }

  readonly property string pluginRoot: urlToPath(Qt.resolvedUrl("../"))
  readonly property var exeCandidates: [
    pluginRoot + "omarchy-guard",
    Quickshell.env("HOME") + "/.local/bin/omarchy-guard"
  ]
  property int exeIndex: 0
  readonly property string guardExe: exeCandidates[Math.min(exeIndex, exeCandidates.length - 1)]

  // Quickshell's Process emits no `exited` when the command cannot be started
  // (QProcess FailedToStart) — `running` simply drops back to false. So a
  // missing bundled executable can never be recognised by an exit code; it is
  // recognised by "stopped without ever having exited".
  //
  // That flag is per-process, not shared. One `exeSawExit` for both Processes
  // meant a summary that exited normally could mask a check that never started
  // (leaving the button stuck on "Checking…" forever), and a check that exited
  // could suppress the summary's fallback. Each Process also carries the
  // candidate index it was actually launched at, and a token that makes a
  // deferred relaunch queued by a superseded attempt a no-op.
  //
  // All three are set by launchSummary/launchCheck immediately before
  // `running = true`, never from an onRunningChanged handler: FailedToStart
  // emits no running=true, so a handler-based reset is skipped on exactly the
  // attempts that depend on it. Every `running = true` in this file goes
  // through one of those two helpers for that reason.
  property bool exeExhausted: false
  property bool exeResolved: false

  property bool summarySawExit: false
  property int summaryLaunchIndex: 0
  property int summaryToken: 0

  property bool checkSawExit: false
  property int checkLaunchIndex: 0
  property int checkToken: 0

  // Compare-and-set, so two processes discovering the same dead candidate
  // advance past it once rather than skipping the next one.
  function advanceExe(fromIndex) {
    root.exeIndex = ExeFallback.advanceFrom(
      root.exeIndex, fromIndex, root.exeCandidates.length)
    return root.exeIndex > fromIndex
  }

  // The only two places `running = true` is assigned. Returns false when the
  // Process was already running, so no caller can queue a duplicate launch.
  function launchSummary() {
    if (summaryProc.running) return false
    var a = ExeFallback.beginAttempt(root.exeIndex, root.summaryToken)
    root.summaryLaunchIndex = a.launchIndex
    root.summarySawExit = a.sawExit
    root.summaryToken = a.token
    summaryProc.running = true
    return true
  }

  function launchCheck() {
    if (checkProc.running) return false
    var a = ExeFallback.beginAttempt(root.exeIndex, root.checkToken)
    root.checkLaunchIndex = a.launchIndex
    root.checkSawExit = a.sawExit
    root.checkToken = a.token
    checkProc.running = true
    return true
  }

  // Executable resolution has produced an answer: some candidate really ran.
  function exeSettled() {
    root.exeResolved = true
    if (root.checkPending) root.startCheck()
  }

  function exeGaveUp() {
    root.exeExhausted = true
    root.exeResolved = true
    if (root.checkPending) {
      root.checkPending = false
      root.checking = false
      root.checkError = "omarchy-guard could not be found or run"
    }
  }

  function handleSummaryStopped() {
    // It really ran: onExited already dealt with whatever it returned. A
    // non-zero exit is an answer, never a reason to try another executable.
    if (root.summarySawExit) return

    var d = ExeFallback.decideOnStopped(
      root.summaryLaunchIndex, root.exeCandidates.length, false)
    if (d.action === "retry" && root.advanceExe(root.summaryLaunchIndex)) {
      var token = root.summaryToken
      // Relaunch outside this signal handler: `running` is mid-transition.
      // launchSummary bumps the token, so a callback queued by an attempt that
      // has since been superseded sees a token mismatch and does nothing.
      Qt.callLater(function() {
        if (ExeFallback.deferredRetryIsStale(token, root.summaryToken, summaryProc.running))
          return
        root.launchSummary()
      })
      return
    }
    root.exeGaveUp()
    if (!root.loaded) {
      root.loadError = "omarchy-guard could not be found or run"
      root.loaded = true
    }
  }

  function handleCheckStopped() {
    if (root.checkSawExit) return

    var d = ExeFallback.decideOnStopped(
      root.checkLaunchIndex, root.exeCandidates.length, false)
    if (d.action === "retry" && root.advanceExe(root.checkLaunchIndex)) {
      var token = root.checkToken
      Qt.callLater(function() {
        if (ExeFallback.deferredRetryIsStale(token, root.checkToken, checkProc.running))
          return
        root.launchCheck()
      })
      return
    }
    // Nothing left to try. The button must never be left saying "Checking…".
    root.checking = false
    root.checkError = "omarchy-guard could not be found or run"
    root.exeGaveUp()
  }

  function shortTime(iso) {
    if (!iso) return "never"
    // "2026-08-16T22:44:28Z" -> "2026-08-16 22:44"
    var m = String(iso).match(/^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2})/)
    return m ? (m[1] + " " + m[2] + " UTC") : String(iso)
  }

  function stateLabel(s) {
    if (s === "drift") return "CHANGED ON DISK"
    if (s === "update") return "UPDATE — UNREVIEWED"
    if (s === "reviewed") return "UPDATE — REVIEWED"
    return "PINNED"
  }

  function stateColor(s) {
    if (s === "drift") return root.urgent
    if (s === "update" || s === "reviewed") return Color.accent
    return root.dim
  }

  // "CHANGED ON DISK" covers several different conditions — edited files, a
  // reappeared .git, or a baseline this build cannot verify at all — and the
  // remedy differs for each. `check` records which one it was in drift_reason;
  // show that when it is there, and keep the old wording for entries written
  // before the field existed.
  function driftMessage(m) {
    var reason = m.drift_reason ? String(m.drift_reason) : ""
    var body = reason.length > 0
      ? reason.charAt(0).toUpperCase() + reason.slice(1)
      : "Installed files no longer match the approved commit"
    return body.replace(/[.\s]+$/, "") + "."
  }

  function applySummary(text) {
    var data
    try {
      data = JSON.parse(text)
    } catch (e) {
      root.loadError = "could not parse guard output"
      root.loaded = true
      return
    }
    if (!data || typeof data !== "object") {
      root.loadError = "unexpected guard output"
      root.loaded = true
      return
    }
    root.managed = data.managed || []
    root.unmanaged = data.unmanaged || []
    root.driftCount = (data.counts && data.counts.drift) || 0
    root.updateCount = (data.counts && data.counts.updates) || 0
    root.lastCheck = data.last_check || ""
    root.omarchyVersion = data.omarchy_version || ""
    root.timerActive = data.timer_active === true
    root.loadError = ""
    root.loaded = true
  }

  Process {
    id: summaryProc
    command: [root.guardExe, "summary"]
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: root.applySummary(text)
    }
    // Only the stopped edge is handled. The attempt state was already set by
    // launchSummary before `running = true`; doing it here instead would skip
    // every FailedToStart attempt, since QProcess emits no running=true for one.
    onRunningChanged: {
      if (running) return
      // Stopped. If `exited` never fired, this candidate could not be started
      // at all — advance to the next one instead of reporting a guard failure.
      root.handleSummaryStopped()
    }
    onExited: function(code) {
      root.summarySawExit = true
      root.exeSettled()
      if (code !== 0 && !root.loaded) {
        root.loadError = "omarchy-guard could not be run"
        root.loaded = true
      }
    }
  }

  // A manual poll; the daily timer is what normally does this.
  Process {
    id: checkProc
    command: [root.guardExe, "check", "--notify"]
    onRunningChanged: {
      if (running) return
      root.handleCheckStopped()
    }
    onExited: function(code) {
      root.checkSawExit = true
      root.checking = false
      root.checkError = code === 0 ? "" : "the check did not complete"
      root.exeSettled()
      root.refresh()
    }
  }

  function refresh() {
    root.launchSummary()                 // no-op while it is already running
  }

  // Start the check only once the executable is settled. Launching while the
  // summary is still walking the candidate list would run `check` against a
  // candidate that list is in the middle of discarding.
  function runCheck() {
    if (root.checking || root.checkPending || checkProc.running) return
    if (root.exeExhausted) {
      root.checkError = "omarchy-guard could not be found or run"
      return
    }
    if (!root.exeResolved) {
      root.checkPending = true
      root.refresh()                     // which is what settles it
      return
    }
    root.startCheck()
  }

  function startCheck() {
    if (checkProc.running) return
    root.checkPending = false
    root.checking = true
    root.checkError = ""
    root.launchCheck()
  }

  onOpenedChanged: if (opened) refresh()
  Component.onCompleted: refresh()

  // Refresh only while open: the panel is a viewer, not a poller.
  Timer {
    interval: root.refreshSeconds * 1000
    running: root.opened
    repeat: true
    onTriggered: root.refresh()
  }

  // The base Panel is only an Item owning the open/close lifecycle — it draws
  // nothing. The visible popup is this card, anchored to the bar button.
  PopupCard {
    id: card
    anchorItem: root.anchorItem
    owner: root.hostWidget || root
    bar: root.bar
    open: root.opened
    contentWidth: card.fittedContentWidth(Style.space(430))
    contentHeight: card.fittedContentHeight(content.implicitHeight)

  // Every Text below pins `textFormat: Text.PlainText`, without exception.
  // Qt's default is AutoText, which sniffs the string and renders it as rich
  // text when it looks like markup — so a plugin id, a ref, a drift reason, an
  // `omarchy version` string or a plugins-directory name containing
  // `<img src="http://…">` would become a live fetch from this panel. Most of
  // those values come from a file the user can edit or a directory anyone can
  // create. The rule is applied to the literal strings too: an exception is a
  // thing to get wrong later, and a blanket rule is checkable by the tests.
  Column {
    id: content
    width: parent ? parent.width : Style.space(420)
    spacing: Style.space(12)

    // ---- header -------------------------------------------------------------
    Item {
      width: parent.width
      implicitHeight: Math.max(heroIcon.implicitHeight, heroText.implicitHeight)

      Text {
        id: heroIcon
        textFormat: Text.PlainText
        text: root.driftCount > 0 ? "󱅧" : "󰒃"
        color: root.driftCount > 0 ? root.urgent : root.fg
        font.family: root.fontFamily
        font.pixelSize: Style.font.display
        anchors.left: parent.left
        anchors.verticalCenter: parent.verticalCenter
      }

      Column {
        id: heroText
        anchors.left: heroIcon.right
        anchors.leftMargin: Style.space(12)
        anchors.right: parent.right
        anchors.verticalCenter: parent.verticalCenter
        spacing: Style.space(2)

        Text {
          textFormat: Text.PlainText
          text: "Extension Guard"
          color: root.fg
          font.family: root.fontFamily
          font.pixelSize: Style.font.title
          font.bold: true
        }

        Text {
          textFormat: Text.PlainText
          text: {
            if (!root.loaded) return "Loading…"
            if (root.loadError) return root.loadError
            var bits = [root.managed.length + " pinned"]
            if (root.updateCount > 0) bits.push(root.updateCount + " update" + (root.updateCount > 1 ? "s" : ""))
            if (root.driftCount > 0) bits.push(root.driftCount + " changed on disk")
            if (root.unmanaged.length > 0) bits.push(root.unmanaged.length + " unmanaged")
            return bits.join(" · ")
          }
          color: root.driftCount > 0 ? root.urgent : root.dim
          font.family: root.fontFamily
          font.pixelSize: Style.font.bodySmall
          width: parent.width
          elide: Text.ElideRight
        }
      }
    }

    PanelSeparator { foreground: root.fg }

    // ---- guard-managed plugins ----------------------------------------------
    Text {
      visible: root.managed.length > 0
      textFormat: Text.PlainText
      text: "MANAGED BY GUARD"
      color: root.dim
      font.family: root.fontFamily
      font.pixelSize: Style.font.caption
      font.bold: true
      font.letterSpacing: Style.font.caption * 0.12
    }

    Column {
      width: parent.width
      spacing: Style.space(10)

      Repeater {
        model: root.managed

        Item {
          required property var modelData
          width: parent.width
          implicitHeight: rowText.implicitHeight

          Column {
            id: rowText
            width: parent.width
            spacing: Style.space(2)

            Item {
              width: parent.width
              implicitHeight: Math.max(nameText.implicitHeight, badge.implicitHeight)

              Text {
                id: nameText
                textFormat: Text.PlainText
                text: modelData.id
                color: root.fg
                font.family: root.fontFamily
                font.pixelSize: Style.font.bodySmall
                font.bold: true
                anchors.left: parent.left
                anchors.right: badge.left
                anchors.rightMargin: Style.space(8)
                anchors.verticalCenter: parent.verticalCenter
                elide: Text.ElideRight
              }

              Text {
                id: badge
                textFormat: Text.PlainText
                text: root.stateLabel(modelData.state)
                color: root.stateColor(modelData.state)
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption
                font.bold: true
                anchors.right: parent.right
                anchors.verticalCenter: parent.verticalCenter
              }
            }

            Text {
              textFormat: Text.PlainText
              text: {
                var s = "pinned " + modelData.pinned + " · " + modelData.ref
                if (modelData.candidate) s += "  →  " + modelData.candidate
                return s
              }
              color: root.dim
              font.family: root.fontFamily
              font.pixelSize: Style.font.caption
              width: parent.width
              elide: Text.ElideRight
            }

            // Pinned but not running is easy to mistake for "not installed" —
            // the plugin is on disk and simply never enabled, which looks
            // identical from the bar.
            Text {
              visible: !modelData.installed || !modelData.enabled
              textFormat: Text.PlainText
              text: !modelData.installed
                ? "Files are missing from the plugins directory."
                : "Installed but not enabled — it is not running. Enable with:  "
                  + "omarchy plugin enable " + modelData.id
              color: root.urgent
              font.family: root.fontFamily
              font.pixelSize: Style.font.caption
              width: parent.width
              wrapMode: Text.WordWrap
            }

            Text {
              visible: modelData.state === "update" || modelData.state === "reviewed"
              textFormat: Text.PlainText
              text: "omarchy-guard review " + modelData.id
              color: root.alpha(Color.accent, 0.9)
              font.family: root.fontFamily
              font.pixelSize: Style.font.caption
              width: parent.width
              elide: Text.ElideRight
            }

            Text {
              visible: modelData.state === "drift"
              textFormat: Text.PlainText
              text: root.driftMessage(modelData)
                + (modelData.rollback_available
                   ? "  Restore with:  omarchy-guard rollback " + modelData.id
                   : "")
              color: root.urgent
              font.family: root.fontFamily
              font.pixelSize: Style.font.caption
              width: parent.width
              wrapMode: Text.WordWrap
            }
          }
        }
      }
    }

    // ---- plugins the guard does not cover -----------------------------------
    PanelSeparator {
      visible: root.unmanaged.length > 0
      foreground: root.fg
    }

    Column {
      visible: root.unmanaged.length > 0
      width: parent.width
      spacing: Style.space(6)

      Text {
        textFormat: Text.PlainText
        text: "NOT MANAGED BY GUARD"
        color: root.urgent
        font.family: root.fontFamily
        font.pixelSize: Style.font.caption
        font.bold: true
        font.letterSpacing: Style.font.caption * 0.12
      }

      Text {
        textFormat: Text.PlainText
        text: "These can be updated without review."
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.caption
        width: parent.width
        wrapMode: Text.WordWrap
      }

      Repeater {
        model: root.unmanaged

        Text {
          required property var modelData
          text: "• " + (modelData.id || modelData)
            + (modelData.enabled === false ? "  (not enabled)" : "")
          // These are directory names read straight out of the plugins folder,
          // i.e. attacker-chosen strings. AutoText would sniff them as rich text
          // and render embedded markup — an <img src=...> in a directory name
          // would become a live fetch from this panel. Pin the format instead.
          textFormat: Text.PlainText
          color: root.fg
          font.family: root.fontFamily
          font.pixelSize: Style.font.caption
          width: parent.width
          elide: Text.ElideRight
        }
      }
    }

    PanelSeparator { foreground: root.fg }

    // ---- footer -------------------------------------------------------------
    Item {
      width: parent.width
      implicitHeight: Math.max(footText.implicitHeight, checkButton.implicitHeight)

      Column {
        id: footText
        anchors.left: parent.left
        anchors.right: checkButton.left
        anchors.rightMargin: Style.space(10)
        anchors.verticalCenter: parent.verticalCenter
        spacing: Style.space(2)

        Text {
          textFormat: Text.PlainText
          text: "Omarchy " + (root.omarchyVersion || "—")
          color: root.fg
          font.family: root.fontFamily
          font.pixelSize: Style.font.caption
          font.bold: true
        }

        Text {
          textFormat: Text.PlainText
          text: "Last check " + root.shortTime(root.lastCheck)
            + (root.timerActive ? " · daily timer on" : " · TIMER OFF")
          color: root.timerActive ? root.dim : root.urgent
          font.family: root.fontFamily
          font.pixelSize: Style.font.caption
          width: parent.width
          elide: Text.ElideRight
        }

        // A check that could not be started reports here. Without this the
        // only symptom was a button that stopped saying "Checking…" and
        // nothing else ever happening.
        Text {
          visible: root.checkError.length > 0
          textFormat: Text.PlainText
          text: root.checkError
          color: root.urgent
          font.family: root.fontFamily
          font.pixelSize: Style.font.caption
          width: parent.width
          elide: Text.ElideRight
        }
      }

      Rectangle {
        id: checkButton
        anchors.right: parent.right
        anchors.verticalCenter: parent.verticalCenter
        implicitWidth: checkLabel.implicitWidth + Style.space(20)
        implicitHeight: checkLabel.implicitHeight + Style.space(12)
        radius: Style.space(6)
        color: checkArea.containsMouse
          ? root.alpha(root.fg, 0.16)
          : root.alpha(root.fg, 0.08)

        Text {
          id: checkLabel
          anchors.centerIn: parent
          textFormat: Text.PlainText
          text: (root.checking || root.checkPending) ? "Checking…" : "Check now"
          color: root.fg
          font.family: root.fontFamily
          font.pixelSize: Style.font.caption
          font.bold: true
        }

        MouseArea {
          id: checkArea
          anchors.fill: parent
          hoverEnabled: true
          cursorShape: Qt.PointingHandCursor
          onClicked: root.runCheck()
        }
      }
    }
  }
  }
}
