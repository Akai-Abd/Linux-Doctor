import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

RowLayout {
    id: summary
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
        contentItem: ColumnLayout {
            Label { text: qsTr("Findings"); font.bold: true }
            Label { text: String(summary.findingsTotal); font.pixelSize: 22 }
            Item { Layout.fillHeight: true }
        }
    }
    Frame {
        Layout.fillWidth: true
        Layout.fillHeight: true
        contentItem: ColumnLayout {
            Label { text: qsTr("High / Critical"); font.bold: true }
            Label { text: String(summary.highOrCriticalTotal); font.pixelSize: 22 }
            Item { Layout.fillHeight: true }
        }
    }
    Frame {
        Layout.fillWidth: true
        Layout.fillHeight: true
        contentItem: ColumnLayout {
            Label { text: qsTr("Unknown checks"); font.bold: true }
            Label { text: String(summary.unknownChecksTotal); font.pixelSize: 22 }
            Item { Layout.fillHeight: true }
        }
    }
    Frame {
        Layout.fillWidth: true
        Layout.fillHeight: true
        contentItem: ColumnLayout {
            Label { text: qsTr("Last scan"); font.bold: true }
            Label { text: summary.lastScanLabel; wrapMode: Text.WordWrap; Layout.fillWidth: true }
            Item { Layout.fillHeight: true }
        }
    }
}
