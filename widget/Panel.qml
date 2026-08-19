import QtQuick
import Quickshell
import Quickshell.Io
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

  readonly property string guardExe: Quickshell.env("HOME") + "/.local/bin/omarchy-guard"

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
    onExited: function(code) {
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
    onExited: function(code) {
      root.checking = false
      summaryProc.running = true
    }
  }

  function refresh() {
    if (!summaryProc.running) summaryProc.running = true
  }

  function runCheck() {
    if (root.checking) return
    root.checking = true
    checkProc.running = true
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
          text: "Extension Guard"
          color: root.fg
          font.family: root.fontFamily
          font.pixelSize: Style.font.title
          font.bold: true
        }

        Text {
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
              text: "omarchy-guard review " + modelData.id
              color: root.alpha(Color.accent, 0.9)
              font.family: root.fontFamily
              font.pixelSize: Style.font.caption
              width: parent.width
              elide: Text.ElideRight
            }

            Text {
              visible: modelData.state === "drift"
              // PlainText: drift_reason is registry data rather than a literal
              // authored here, and Text auto-detects rich text by default.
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
        text: "NOT MANAGED BY GUARD"
        color: root.urgent
        font.family: root.fontFamily
        font.pixelSize: Style.font.caption
        font.bold: true
        font.letterSpacing: Style.font.caption * 0.12
      }

      Text {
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
          text: "Omarchy " + (root.omarchyVersion || "—")
          color: root.fg
          font.family: root.fontFamily
          font.pixelSize: Style.font.caption
          font.bold: true
        }

        Text {
          text: "Last check " + root.shortTime(root.lastCheck)
            + (root.timerActive ? " · daily timer on" : " · TIMER OFF")
          color: root.timerActive ? root.dim : root.urgent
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
          text: root.checking ? "Checking…" : "Check now"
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
