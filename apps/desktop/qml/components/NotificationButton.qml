import QtQuick
import QtQuick.Controls

ToolButton {
    id: button
    property int unreadCount: 0
    text: unreadCount > 0 ? qsTr("Notifications (%1)").arg(unreadCount) : qsTr("Notifications")
    activeFocusOnTab: true

    Accessible.role: Accessible.Button
    Accessible.name: qsTr("Notifications")
    Accessible.description: qsTr("Open recent diagnostic activity and alerts")
}
