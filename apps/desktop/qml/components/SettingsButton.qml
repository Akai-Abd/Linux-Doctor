import QtQuick
import QtQuick.Controls

ToolButton {
    id: button
    text: qsTr("Settings")
    activeFocusOnTab: true

    Accessible.role: Accessible.Button
    Accessible.name: qsTr("Settings")
    Accessible.description: qsTr("Open privacy, retention, and update settings")
}
