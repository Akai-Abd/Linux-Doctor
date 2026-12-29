import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

ColumnLayout {
    id: timeline
    property var theme: null
    property var transaction: ({})
    spacing: 8

    Accessible.role: Accessible.List
    Accessible.name: qsTr("Repair transaction timeline")
    Accessible.description: qsTr("Shows persisted state transitions and step outcomes")

    Label {
        text: timeline.transaction && timeline.transaction.outcome_label ? timeline.transaction.outcome_label : qsTr("No repair transaction active")
        font.bold: true
        font.pixelSize: 13
        color: timeline.theme ? timeline.theme.textPrimary : palette.windowText
    }

    RepairStepList {
        Layout.fillWidth: true
        theme: timeline.theme
        steps: timeline.transaction ? (timeline.transaction.steps || []) : []
    }
}
