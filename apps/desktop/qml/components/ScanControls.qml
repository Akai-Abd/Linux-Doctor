import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

RowLayout {
    id: controls
    property var theme: null
    property bool canCancel: false
    property bool canStart: true
    property bool isScanning: false
    signal startRequested()
    signal cancelRequested()
    spacing: 12

    Accessible.role: Accessible.Grouping
    Accessible.name: qsTr("Scan controls")
    Accessible.description: qsTr("Start or cancel a read-only diagnostic scan")

    Button {
        id: startBtn
        text: controls.isScanning ? qsTr("Scan running…") : qsTr("Run diagnostic scan")
        enabled: !controls.isScanning && controls.canStart
        activeFocusOnTab: true
        leftPadding: 16
        rightPadding: 16
        implicitHeight: 36
        onClicked: controls.startRequested()
        background: Rectangle {
            radius: controls.theme ? controls.theme.radiusSm : 6
            color: startBtn.enabled
                ? (startBtn.hovered ? (controls.theme ? controls.theme.accentHover : palette.highlight) : (controls.theme ? controls.theme.accent : palette.highlight))
                : (controls.theme ? controls.theme.bgSubtle : palette.mid)
            border.color: startBtn.visualFocus ? (controls.theme ? controls.theme.accentCyan : palette.highlight) : "transparent"
            border.width: startBtn.visualFocus ? 2 : 0
        }
        contentItem: Label {
            text: startBtn.text
            font.pixelSize: 13
            font.weight: Font.DemiBold
            color: startBtn.enabled
                ? (controls.theme ? controls.theme.accentText : palette.highlightedText)
                : (controls.theme ? controls.theme.textMuted : palette.windowText)
            horizontalAlignment: Text.AlignHCenter
            verticalAlignment: Text.AlignVCenter
        }
        Accessible.name: qsTr("Run diagnostic scan")
    }

    Button {
        text: qsTr("Cancel scan")
        enabled: controls.canCancel
        activeFocusOnTab: true
        implicitHeight: 36
        leftPadding: 14
        rightPadding: 14
        onClicked: controls.cancelRequested()
        Accessible.name: qsTr("Cancel active diagnostic scan")
    }
}
