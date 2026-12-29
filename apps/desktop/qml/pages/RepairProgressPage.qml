import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ScrollView {
    id: page
    property var theme: null
    property var viewModel: ({})
    property bool isRepairing: false
    signal cancelRepairClicked()

    function derivedBannerStatus() {
        if (page.viewModel && page.viewModel.banner_status) {
            return page.viewModel.banner_status
        }
        var tx = page.viewModel ? page.viewModel.active_transaction : null
        if (!tx || !tx.state) {
            return "idle"
        }
        switch (tx.state) {
        case "preflight":
        case "executing":
        case "verifying":
        case "rolling_back":
            return "loading"
        case "succeeded":
            return (tx.outcome_label === "Repaired and verified") ? "success" : "failure"
        case "partially_succeeded":
            return "failure"
        case "failed":
        case "rolled_back":
        case "rollback_failed":
        case "needs_manual_intervention":
        case "needs_recovery":
            return "failure"
        case "cancelled":
            return "cancelled"
        default:
            return "idle"
        }
    }

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("Repair progress")
    Accessible.description: qsTr("Shows repair state transitions, verification outcome, and backend status")

    ColumnLayout {
        width: page.availableWidth
        spacing: 14

        Label {
            text: qsTr("Repair progress")
            font.pixelSize: 22
            font.bold: true
            color: page.theme ? page.theme.textPrimary : palette.windowText
            Accessible.role: Accessible.Heading
            Accessible.name: qsTr("Repair progress")
        }

        AsyncStateBanner {
            Layout.fillWidth: true
            theme: page.theme
            status: page.derivedBannerStatus()
            progress: page.viewModel.progress || ({ mode: "indeterminate", label: "" })
            message: page.viewModel.backend_status || ""
        }

        Button {
            visible: page.isRepairing || Boolean(page.viewModel && page.viewModel.can_cancel)
            text: qsTr("Cancel repair")
            activeFocusOnTab: true
            onClicked: page.cancelRepairClicked()
            Accessible.name: qsTr("Cancel active repair")
        }

        TransactionTimeline {
            Layout.fillWidth: true
            theme: page.theme
            transaction: page.viewModel.active_transaction || ({})
        }

        VerificationSummary {
            Layout.fillWidth: true
            theme: page.theme
            outcomeLabel: (page.viewModel.active_transaction && page.viewModel.active_transaction.outcome_label) ? page.viewModel.active_transaction.outcome_label : qsTr("Unavailable")
            rollbackStatus: (page.viewModel.active_transaction && page.viewModel.active_transaction.rollback_status) ? page.viewModel.active_transaction.rollback_status : qsTr("No backup recorded")
        }
    }
}
