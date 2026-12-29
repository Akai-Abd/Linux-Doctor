import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

ColumnLayout {
    id: activity
    property var theme: null
    property var items: []
    spacing: 8

    Accessible.role: Accessible.List
    Accessible.name: qsTr("Recent activity")
    Accessible.description: qsTr("Recent notifications and scan alerts")

    Label {
        visible: !activity.items || activity.items.length === 0
        text: qsTr("No recent notifications.")
        color: activity.theme ? activity.theme.textMuted : palette.windowText
    }

    Repeater {
        model: activity.items || []
        Frame {
            required property var modelData
            Layout.fillWidth: true
            padding: 12
            background: Rectangle {
                color: activity.theme ? activity.theme.bgCard : palette.base
                border.color: (modelData && modelData.is_read === false && activity.theme)
                    ? activity.theme.accentCyan
                    : (activity.theme ? activity.theme.border : palette.mid)
                border.width: 1
                radius: activity.theme ? activity.theme.radiusMd : 8
            }
            contentItem: ColumnLayout {
                spacing: 2
                Label {
                    text: modelData.title || ""
                    font.bold: true
                    font.pixelSize: 13
                    color: activity.theme ? activity.theme.textPrimary : palette.windowText
                }
                Label {
                    text: modelData.body || ""
                    font.pixelSize: 12
                    color: activity.theme ? activity.theme.textMuted : palette.windowText
                    wrapMode: Text.WordWrap
                    Layout.fillWidth: true
                }
            }
        }
    }
}
