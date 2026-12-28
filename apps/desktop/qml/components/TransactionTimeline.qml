import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

ColumnLayout {
    id: timeline
    property var transaction: ({})
    spacing: 6

    Accessible.role: Accessible.List
    Accessible.name: qsTr("Repair transaction timeline")
    Accessible.description: qsTr("Shows persisted state transitions and step outcomes")

    Label {
        text: timeline.transaction && timeline.transaction.outcome_label ? timeline.transaction.outcome_label : qsTr("No repair transaction active")
        font.bold: true
    }

    RepairStepList {
        Layout.fillWidth: true
        steps: timeline.transaction ? (timeline.transaction.steps || []) : []
    }
}
