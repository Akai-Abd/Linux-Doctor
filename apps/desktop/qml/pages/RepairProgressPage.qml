import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ScrollView {
    id: page
    property var viewModel: ({})

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("Repair progress")
    Accessible.description: qsTr("Shows repair state transitions, verification outcome, and backend status")

    ColumnLayout {
        width: page.availableWidth
        spacing: 14

        Label { text: qsTr("Repair progress"); font.pixelSize: 24; font.bold: true; Accessible.role: Accessible.Heading; Accessible.name: qsTr("Repair progress") }

        AsyncStateBanner {
            Layout.fillWidth: true
            status: "idle"
            progress: page.viewModel.progress || ({ mode: "indeterminate", label: "" })
            message: page.viewModel.backend_status || ""
        }

        TransactionTimeline {
            Layout.fillWidth: true
            transaction: page.viewModel.active_transaction || ({})
        }

        VerificationSummary {
            Layout.fillWidth: true
            outcomeLabel: (page.viewModel.active_transaction && page.viewModel.active_transaction.outcome_label) ? page.viewModel.active_transaction.outcome_label : qsTr("Unavailable")
            rollbackStatus: (page.viewModel.active_transaction && page.viewModel.active_transaction.rollback_status) ? page.viewModel.active_transaction.rollback_status : qsTr("No backup recorded")
        }
    }
}
