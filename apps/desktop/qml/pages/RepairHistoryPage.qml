import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ScrollView {
    id: page
    property var viewModel: ({})

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("Repair history")
    Accessible.description: qsTr("Immutable read-only history of persisted repair transactions and verification states")

    ColumnLayout {
        width: page.availableWidth
        spacing: 12

        Label { text: qsTr("Repair history"); font.pixelSize: 24; font.bold: true; Accessible.role: Accessible.Heading; Accessible.name: qsTr("Repair history") }
        Label { text: page.viewModel.notice || ""; wrapMode: Text.WordWrap; Layout.fillWidth: true }

        Label {
            visible: !page.viewModel.transactions || page.viewModel.transactions.length === 0
            text: qsTr("No repair transactions recorded.")
        }

        Repeater {
            model: page.viewModel.transactions || []
            Frame {
                Layout.fillWidth: true
                contentItem: ColumnLayout {
                    RiskBadge {
                        labelText: (modelData.risk && modelData.risk.label) ? modelData.risk.label : qsTr("Unavailable")
                        iconToken: (modelData.risk && modelData.risk.icon) ? modelData.risk.icon : "info-circle"
                    }
                    Label { text: qsTr("%1 • %2").arg(modelData.playbook_id || qsTr("Unavailable")).arg(modelData.outcome_label || qsTr("Unknown")); font.bold: true }
                    Label { text: modelData.rollback_status || "" }
                    Label { text: qsTr("Correlation ID: %1").arg(modelData.audit_correlation_id || "") }
                }
            }
        }
    }
}
