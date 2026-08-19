import QtQuick
import qs.Commons
import qs.Ui

// Bar entry for Extension Guard: a shield that reports how the guard sees your
// installed plugins. The panel is loaded once so its last snapshot survives
// between opens.
BarWidget {
  id: root
  moduleName: "io.github.vltic.guard"

  function injectPanel() {
    var target = panelLoader.item
    if (!target) return
    if ("bar" in target) target.bar = root.bar
    if ("settings" in target) target.settings = root.settings
    if ("anchorItem" in target) target.anchorItem = button
    if ("hostWidget" in target) target.hostWidget = root
  }

  function togglePanel() {
    if (panelLoader.item && panelLoader.item.toggle) panelLoader.item.toggle()
  }

  readonly property bool opened: panelLoader.item ? panelLoader.item.opened === true : false

  function open() {
    if (panelLoader.item && panelLoader.item.open) panelLoader.item.open()
  }

  function close() {
    if (panelLoader.item && panelLoader.item.close) panelLoader.item.close()
  }

  readonly property bool popoutSwitchClosing:
    panelLoader.item ? panelLoader.item.popoutSwitchClosing === true : false

  function closeForPopoutSwitch() {
    if (panelLoader.item && panelLoader.item.closeForPopoutSwitch)
      panelLoader.item.closeForPopoutSwitch()
  }

  // Attention states, worst first: something changed on disk that should not
  // have, then updates waiting for review.
  readonly property int driftCount: panelLoader.item ? panelLoader.item.driftCount : 0
  readonly property int updateCount: panelLoader.item ? panelLoader.item.updateCount : 0

  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  onBarChanged: injectPanel()
  onSettingsChanged: injectPanel()

  Loader {
    id: panelLoader
    active: true
    source: Qt.resolvedUrl("Panel.qml")
    visible: false
    onLoaded: {
      root.injectPanel()
      Qt.callLater(root.injectPanel)
    }
  }

  BarIconButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    // Shield, shield-alert when drift is detected.
    text: root.driftCount > 0 ? "󱅧" : "󰒃"
    tooltipText: ""
    onPressed: function(b) { root.togglePanel() }

    // A small dot rather than a number: the count belongs in the panel, the
    // bar only needs to say "there is something to look at".
    Rectangle {
      visible: root.driftCount > 0 || root.updateCount > 0
      width: Style.space(6)
      height: width
      radius: width / 2
      color: root.driftCount > 0
        ? (root.bar && root.bar.urgent !== undefined ? root.bar.urgent : Color.urgent)
        : Color.accent
      anchors.top: parent.top
      anchors.right: parent.right
      anchors.topMargin: Style.space(4)
      anchors.rightMargin: Style.space(2)
    }
  }
}
