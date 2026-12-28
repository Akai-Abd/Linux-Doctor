import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

ColumnLayout {
    id: stepsRoot
    property var steps: []
    spacing: 6

    Accessible.role: Accessible.List
    Accessible.name: qsTr("Repair steps")
    Accessible.description: qsTr("Ordered allowlisted operations, reversibility, and risk indicators")

    Repeater {
        model: stepsRoot.steps || []
        Frame {
            Layout.fillWidth: true
            RowLayout {
                anchors.fill: parent
                spacing: 10
                RiskBadge {
                    labelText: modelData.risk ? modelData.risk.label : qsTr("Informational")
                    iconToken: modelData.risk ? modelData.risk.icon : "info-circle"
                }
                ColumnLayout {
                    Layout.fillWidth: true
                    Label { text: modelData.title || ""; font.bold: true }
                    Label { text: qsTr("Operation: %1 • Reversible: %2").arg(modelData.operation_id || "").arg(modelData.reversible ? qsTr("Yes") : qsTr("No")) }
                }
                Label { text: modelData.state_label || "" }
            }
        }
    }
}
