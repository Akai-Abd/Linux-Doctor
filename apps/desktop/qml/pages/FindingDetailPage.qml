import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ScrollView {
    id: page
    property var theme: null
    property var viewModel: ({})
    signal reviewRepairClicked(string playbookId)

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("Finding detail")
    Accessible.description: qsTr("Inspect evidence, explanation, limitations, and repair review options")

    ColumnLayout {
        width: page.availableWidth
        spacing: 16

        FindingHeader {
            Layout.fillWidth: true
            theme: page.theme
            headerDto: page.viewModel.header || ({})
        }

        ExplanationPanel {
            Layout.fillWidth: true
            theme: page.theme
            explanation: page.viewModel.explanation || ""
            limitations: page.viewModel.limitations || []
        }

        EvidenceTable {
            Layout.fillWidth: true
            theme: page.theme
            evidence: page.viewModel.evidence || []
        }

        RepairOptionList {
            Layout.fillWidth: true
            theme: page.theme
            remediationIds: page.viewModel.remediation_ids || []
            availabilityNote: page.viewModel.repair_availability_note || ""
            onReviewRequested: function(pbId) { page.reviewRepairClicked(pbId) }
        }
    }
}
