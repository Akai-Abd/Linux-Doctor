import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

ColumnLayout {
    id: header
    property var theme: null
    property var headerDto: ({})
    spacing: 8

    Accessible.role: Accessible.Heading
    Accessible.name: headerDto.title || qsTr("No finding selected")
    Accessible.description: qsTr("Finding severity, confidence, and honesty outcome status")

    Label {
        text: header.headerDto.title || qsTr("Select a finding to inspect evidence")
        font.pixelSize: 22
        font.bold: true
        color: header.theme ? header.theme.textPrimary : palette.windowText
        wrapMode: Text.WordWrap
        Layout.fillWidth: true
    }

    RowLayout {
        spacing: 12
        RiskBadge {
            theme: header.theme
            labelText: header.headerDto.severity_label || qsTr("Info")
            iconToken: header.headerDto.severity_icon || "info-circle"
        }
        Label {
            text: qsTr("Confidence: %1").arg(header.headerDto.confidence_label || qsTr("Unavailable"))
            font.pixelSize: 12
            color: header.theme ? header.theme.textMuted : palette.windowText
        }
        Label {
            text: qsTr("Result: %1").arg(header.headerDto.status_label || qsTr("Unknown"))
            font.pixelSize: 12
            color: header.theme ? header.theme.textMuted : palette.windowText
        }
    }
}
