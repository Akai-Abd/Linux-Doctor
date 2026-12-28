import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

ColumnLayout {
    id: activity
    property var items: []
    spacing: 6

    Accessible.role: Accessible.List
    Accessible.name: qsTr("Recent activity")
    Accessible.description: qsTr("Recent notifications and scan alerts")

    Label {
        visible: !activity.items || activity.items.length === 0
        text: qsTr("No recent notifications.")
    }

    Repeater {
        model: activity.items || []
        Frame {
            Layout.fillWidth: true
            contentItem: ColumnLayout {
                Label { text: modelData.title || ""; font.bold: true }
                Label { text: modelData.body || ""; wrapMode: Text.WordWrap; Layout.fillWidth: true }
            }
        }
    }
}
