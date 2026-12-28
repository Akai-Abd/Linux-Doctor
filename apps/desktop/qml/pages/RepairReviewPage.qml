import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ScrollView {
    id: page
    property var viewModel: ({})
    signal proceedToProgress()

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("Repair review")
    Accessible.description: qsTr("Inspect exact repair operations, risk disclosure, backups, and typed confirmation controls")

    ColumnLayout {
        width: page.availableWidth
        spacing: 14

        Label { text: qsTr("Repair review"); font.pixelSize: 24; font.bold: true; Accessible.role: Accessible.Heading; Accessible.name: qsTr("Repair review") }

        PlanSummary { Layout.fillWidth: true; plan: page.viewModel || ({}) }
        RiskDisclosure {
            Layout.fillWidth: true
            risk: page.viewModel.risk || ({ label: "Informational", icon: "info-circle" })
            backupNotice: page.viewModel.backup_notice || ""
            availabilityNotice: page.viewModel.execution_availability || ""
        }
        RepairStepList { Layout.fillWidth: true; steps: page.viewModel.steps || [] }
        ApprovalFooter {
            Layout.fillWidth: true
            requiredPhrase: page.viewModel.required_confirmation_phrase || ""
            requiresSeparateStep: true
            onApprovalSubmitted: page.proceedToProgress()
        }
    }
}
