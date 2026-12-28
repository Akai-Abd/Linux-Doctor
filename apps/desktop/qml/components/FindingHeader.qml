import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

ColumnLayout {
    id: header
    property var headerDto: ({})
    spacing: 6

    Accessible.role: Accessible.Heading
    Accessible.name: headerDto.title || qsTr("No finding selected")
    Accessible.description: qsTr("Finding severity, confidence, and honesty outcome status")

    Label {
        text: header.headerDto.title || qsTr("Select a finding to inspect evidence")
        font.pixelSize: 20
        font.bold: true
        wrapMode: Text.WordWrap
        Layout.fillWidth: true
    }

    RowLayout {
        spacing: 10
        RiskBadge {
            labelText: header.headerDto.severity_label || qsTr("Info")
            iconToken: header.headerDto.severity_icon || "info-circle"
        }
        Label { text: qsTr("Confidence: %1").arg(header.headerDto.confidence_label || qsTr("Unavailable")) }
        Label { text: qsTr("Result: %1").arg(header.headerDto.status_label || qsTr("Unknown")) }
    }
}
