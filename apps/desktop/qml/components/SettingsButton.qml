import QtQuick
import QtQuick.Controls

ToolButton {
    id: button
    property var theme: null
    text: qsTr("Settings")
    font.pixelSize: 13
    implicitHeight: 34
    leftPadding: 12
    rightPadding: 12
    activeFocusOnTab: true

    background: Rectangle {
        radius: button.theme ? button.theme.radiusSm : 6
        color: button.hovered
            ? (button.theme ? button.theme.bgHover : palette.midlight)
            : (button.theme ? button.theme.bgCard : palette.button)
        border.color: button.visualFocus
            ? (button.theme ? button.theme.accent : palette.highlight)
            : (button.theme ? button.theme.border : palette.mid)
        border.width: button.visualFocus ? 2 : 1
    }

    contentItem: Label {
        text: button.text
        font.pixelSize: 13
        color: button.theme ? button.theme.textPrimary : palette.buttonText
        horizontalAlignment: Text.AlignHCenter
        verticalAlignment: Text.AlignVCenter
    }

    Accessible.role: Accessible.Button
    Accessible.name: qsTr("Settings")
    Accessible.description: qsTr("Open privacy, retention, and update settings")
}
