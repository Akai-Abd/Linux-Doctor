import QtQuick
import QtQuick.Controls

ToolButton {
    id: button
    property var theme: null
    property int unreadCount: 0
    text: unreadCount > 0 ? qsTr("Notifications (%1)").arg(unreadCount) : qsTr("Notifications")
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
        border.color: button.unreadCount > 0 && button.theme
            ? button.theme.accentCyan
            : (button.theme ? button.theme.border : palette.mid)
        border.width: button.visualFocus ? 2 : 1
    }

    contentItem: Label {
        text: button.text
        font.pixelSize: 13
        font.weight: button.unreadCount > 0 ? Font.DemiBold : Font.Normal
        color: button.theme ? button.theme.textPrimary : palette.buttonText
        horizontalAlignment: Text.AlignHCenter
        verticalAlignment: Text.AlignVCenter
    }

    Accessible.role: Accessible.Button
    Accessible.name: qsTr("Notifications")
    Accessible.description: qsTr("Open recent diagnostic activity and alerts")
}
