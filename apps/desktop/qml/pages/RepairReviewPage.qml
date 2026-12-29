import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ScrollView {
    id: page
    property var theme: null
    property var viewModel: ({})
    property string approvalMessage: ""
    signal proceedToProgress(bool acknowledged, string typedPhrase)

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("Repair review")
    Accessible.description: qsTr("Inspect exact repair operations, risk disclosure, backups, and typed confirmation controls")

    ColumnLayout {
        width: page.availableWidth
        spacing: 14

        Label {
            text: qsTr("Repair review")
            font.pixelSize: 22
            font.bold: true
            color: page.theme ? page.theme.textPrimary : palette.windowText
            Accessible.role: Accessible.Heading
            Accessible.name: qsTr("Repair review")
        }

        PlanSummary { Layout.fillWidth: true; theme: page.theme; plan: page.viewModel || ({}) }
        Label {
            visible: Boolean(page.viewModel && page.viewModel.execution_mode_label)
            text: qsTr("Execution mode: %1").arg((page.viewModel && page.viewModel.execution_mode_label) ? page.viewModel.execution_mode_label : "")
            font.bold: true
            font.pixelSize: 13
            color: page.theme ? page.theme.textPrimary : palette.windowText
            wrapMode: Text.WordWrap
            Layout.fillWidth: true
            Accessible.role: Accessible.StaticText
            Accessible.name: text
        }
        RiskDisclosure {
            Layout.fillWidth: true
            theme: page.theme
            risk: page.viewModel.risk || ({ label: "Unavailable", icon: "info-circle" })
            backupNotice: page.viewModel.backup_notice || ""
            availabilityNotice: page.viewModel.execution_availability || ""
        }
        RepairStepList { Layout.fillWidth: true; theme: page.theme; steps: page.viewModel.steps || [] }
        ApprovalFooter {
            Layout.fillWidth: true
            theme: page.theme
            planId: page.viewModel.plan_id || ""
            requiresTypedConfirmation: Boolean(page.viewModel.risk && page.viewModel.risk.requires_typed_confirmation)
            requiredPhrase: page.viewModel.required_confirmation_phrase || ""
            requiresSeparateStep: true
            canExecute: Boolean(page.viewModel && page.viewModel.can_execute)
            onApprovalSubmitted: function(acknowledged, typedPhrase) {
                page.proceedToProgress(acknowledged, typedPhrase)
            }
        }

        Frame {
            visible: page.approvalMessage !== ""
            Layout.fillWidth: true
            padding: 12
            background: Rectangle {
                color: page.theme ? page.theme.infoBg : palette.alternateBase
                border.color: page.theme ? page.theme.infoBorder : palette.mid
                border.width: 1
                radius: page.theme ? page.theme.radiusSm : 6
            }
            Accessible.role: Accessible.AlertMessage
            Accessible.name: qsTr("Repair approval feedback")
            Accessible.description: page.approvalMessage
            contentItem: Label {
                text: page.approvalMessage
                font.pixelSize: 12
                color: page.theme ? page.theme.infoText : palette.windowText
                wrapMode: Text.WordWrap
                Layout.fillWidth: true
                Accessible.role: Accessible.StaticText
                Accessible.name: page.approvalMessage
            }
        }
    }
}
