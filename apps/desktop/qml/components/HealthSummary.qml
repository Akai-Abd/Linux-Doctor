import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

RowLayout {
    id: summary
    property var theme: null
    property int findingsTotal: 0
    property int highOrCriticalTotal: 0
    property int unknownChecksTotal: 0
    property string lastScanLabel: qsTr("No scans completed yet")
    spacing: 12

    Accessible.role: Accessible.Grouping
    Accessible.name: qsTr("System health summary")
    Accessible.description: qsTr("Findings count, high or critical count, unknown checks, and last scan status")

    Frame {
        Layout.fillWidth: true
        Layout.fillHeight: true
        padding: 14
        background: Rectangle {
            color: summary.theme ? summary.theme.bgCard : palette.base
            border.color: summary.theme ? summary.theme.border : palette.mid
            border.width: 1
            radius: summary.theme ? summary.theme.radiusMd : 8
        }
        contentItem: ColumnLayout {
            spacing: 4
            Label { text: qsTr("Findings"); font.bold: true; font.pixelSize: 12; color: summary.theme ? summary.theme.textMuted : palette.windowText }
            Label { text: String(summary.findingsTotal); font.pixelSize: 24; font.weight: Font.DemiBold; color: summary.theme ? summary.theme.textPrimary : palette.windowText }
            Item { Layout.fillHeight: true }
        }
    }
    Frame {
        Layout.fillWidth: true
        Layout.fillHeight: true
        padding: 14
        background: Rectangle {
            color: summary.theme ? summary.theme.bgCard : palette.base
            border.color: summary.highOrCriticalTotal > 0 && summary.theme ? summary.theme.errorBorder : (summary.theme ? summary.theme.border : palette.mid)
            border.width: 1
            radius: summary.theme ? summary.theme.radiusMd : 8
        }
        contentItem: ColumnLayout {
            spacing: 4
            Label { text: qsTr("High / Critical"); font.bold: true; font.pixelSize: 12; color: summary.theme ? summary.theme.textMuted : palette.windowText }
            Label {
                text: String(summary.highOrCriticalTotal)
                font.pixelSize: 24
                font.weight: Font.DemiBold
                color: summary.highOrCriticalTotal > 0 && summary.theme ? summary.theme.errorText : (summary.theme ? summary.theme.textPrimary : palette.windowText)
            }
            Item { Layout.fillHeight: true }
        }
    }
    Frame {
        Layout.fillWidth: true
        Layout.fillHeight: true
        padding: 14
        background: Rectangle {
            color: summary.theme ? summary.theme.bgCard : palette.base
            border.color: summary.unknownChecksTotal > 0 && summary.theme ? summary.theme.warningBorder : (summary.theme ? summary.theme.border : palette.mid)
            border.width: 1
            radius: summary.theme ? summary.theme.radiusMd : 8
        }
        contentItem: ColumnLayout {
            spacing: 4
            Label { text: qsTr("Unknown checks"); font.bold: true; font.pixelSize: 12; color: summary.theme ? summary.theme.textMuted : palette.windowText }
            Label {
                text: String(summary.unknownChecksTotal)
                font.pixelSize: 24
                font.weight: Font.DemiBold
                color: summary.unknownChecksTotal > 0 && summary.theme ? summary.theme.warningText : (summary.theme ? summary.theme.textPrimary : palette.windowText)
            }
            Item { Layout.fillHeight: true }
        }
    }
    Frame {
        Layout.fillWidth: true
        Layout.fillHeight: true
        padding: 14
        background: Rectangle {
            color: summary.theme ? summary.theme.bgCard : palette.base
            border.color: summary.theme ? summary.theme.border : palette.mid
            border.width: 1
            radius: summary.theme ? summary.theme.radiusMd : 8
        }
        contentItem: ColumnLayout {
            spacing: 4
            Label { text: qsTr("Last scan"); font.bold: true; font.pixelSize: 12; color: summary.theme ? summary.theme.textMuted : palette.windowText }
            Label {
                text: summary.lastScanLabel
                font.pixelSize: 13
                font.weight: Font.Medium
                color: summary.theme ? summary.theme.textPrimary : palette.windowText
                wrapMode: Text.WordWrap
                Layout.fillWidth: true
            }
            Item { Layout.fillHeight: true }
        }
    }
}
