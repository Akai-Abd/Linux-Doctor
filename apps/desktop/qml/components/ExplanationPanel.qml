import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

Frame {
    id: panel
    property string explanation: ""
    property var limitations: []

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("Explanation and limitations")
    Accessible.description: qsTr("Distinguishes confirmed facts from uncertainty and incomplete checks")

    ColumnLayout {
        Layout.fillWidth: true
        spacing: 6
        Label { text: qsTr("Explanation"); font.bold: true }
        Label { text: panel.explanation || qsTr("No explanation available."); wrapMode: Text.WordWrap; Layout.fillWidth: true }
        Label { text: qsTr("Limitations"); font.bold: true; visible: panel.limitations && panel.limitations.length > 0 }
        Repeater {
            model: panel.limitations || []
            Label { text: "• " + String(modelData); wrapMode: Text.WordWrap; Layout.fillWidth: true }
        }
    }
}
