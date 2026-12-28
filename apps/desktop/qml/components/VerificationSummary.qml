import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

Frame {
    id: summary
    property string outcomeLabel: qsTr("Unavailable")
    property string rollbackStatus: qsTr("No backup recorded")

    Accessible.role: Accessible.StaticText
    Accessible.name: qsTr("Verification summary: %1").arg(summary.outcomeLabel)
    Accessible.description: summary.rollbackStatus

    ColumnLayout {
        Layout.fillWidth: true
        spacing: 4
        Label { text: qsTr("Outcome"); font.bold: true }
        Label { text: summary.outcomeLabel; font.pixelSize: 18 }
        Label { text: summary.rollbackStatus; wrapMode: Text.WordWrap; Layout.fillWidth: true }
    }
}
