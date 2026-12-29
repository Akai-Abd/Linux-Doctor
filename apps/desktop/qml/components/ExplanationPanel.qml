import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

Frame {
    id: panel
    property var theme: null
    property string explanation: ""
    property var limitations: []
    padding: 14

    background: Rectangle {
        color: panel.theme ? panel.theme.bgCard : palette.base
        border.color: panel.theme ? panel.theme.border : palette.mid
        border.width: 1
        radius: panel.theme ? panel.theme.radiusMd : 8
    }

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("Explanation and limitations")
    Accessible.description: qsTr("Distinguishes confirmed facts from uncertainty and incomplete checks")

    contentItem: ColumnLayout {
        spacing: 6
        Label { text: qsTr("Explanation"); font.bold: true; font.pixelSize: 13; color: panel.theme ? panel.theme.textPrimary : palette.windowText }
        Label { text: panel.explanation || qsTr("No explanation available."); font.pixelSize: 13; color: panel.theme ? panel.theme.textPrimary : palette.windowText; wrapMode: Text.WordWrap; Layout.fillWidth: true }
        Label { text: qsTr("Limitations"); font.bold: true; font.pixelSize: 13; color: panel.theme ? panel.theme.textMuted : palette.windowText; Layout.topMargin: 6; visible: panel.limitations && panel.limitations.length > 0 }
        Repeater {
            model: panel.limitations || []
            Label {
                required property var modelData
                text: "• " + String(modelData)
                font.pixelSize: 12
                color: panel.theme ? panel.theme.textMuted : palette.windowText
                wrapMode: Text.WordWrap
                Layout.fillWidth: true
            }
        }
    }
}
