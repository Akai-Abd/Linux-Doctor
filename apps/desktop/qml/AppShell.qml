import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "components"
import "pages"

FocusScope {
    id: shell
    property var shellViewModel: ({})
    property string currentPage: "overview"
    property string searchQuery: ""

    signal navigateRequested(string pageId)
    signal findingSelected(string findingId)
    signal repairApprovalSubmitted(bool acknowledged, string typedPhrase)
    signal runScanRequested(var categories)
    signal cancelScanRequested()
    signal exportReportRequested()

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("Application shell")
    Accessible.description: qsTr("Main navigation, header toolbar, and active diagnostic screen")

    Keys.onEscapePressed: shell.cancelScanRequested()

    function pageForId(pageId) {
        switch (pageId) {
        case "overview": return overviewPage
        case "diagnostics": return diagnosticsPage
        case "finding_detail": return findingDetailPage
        case "hardware": return hardwarePage
        case "cpu_memory": return cpuMemoryPage
        case "gpu_display": return gpuDisplayPage
        case "audio": return audioPage
        case "storage": return storagePage
        case "network": return networkPage
        case "packages": return packagesPage
        case "boot_kernel": return bootKernelPage
        case "repair_review": return repairReviewPage
        case "repair_progress": return repairProgressPage
        case "repair_history": return repairHistoryPage
        case "reports": return reportsPage
        case "settings": return settingsPage
        default: return overviewPage
        }
    }

    onCurrentPageChanged: stackView.replace(pageForId(currentPage))

    ColumnLayout {
        anchors.fill: parent
        spacing: 0

        HeaderBar {
            Layout.fillWidth: true
            searchQuery: shell.searchQuery
            onSearchTextChanged: function(query) { shell.searchQuery = query }
            onNotificationsClicked: shell.navigateRequested("overview")
            onSettingsClicked: shell.navigateRequested("settings")
        }

        RowLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            spacing: 0

            NavigationRail {
                Layout.preferredWidth: 220
                Layout.fillHeight: true
                currentPage: shell.currentPage
                items: shell.shellViewModel.navigation || []
                onPageSelected: function(pageId) { shell.navigateRequested(pageId) }
            }

            StackView {
                id: stackView
                Layout.fillWidth: true
                Layout.fillHeight: true
                initialItem: overviewPage
                clip: true

                Accessible.role: Accessible.Pane
                Accessible.name: qsTr("Active page view")
                Accessible.description: qsTr("Displays the currently selected Linux Doctor screen")
            }
        }
    }

    OverviewPage { id: overviewPage; visible: false; viewModel: shell.shellViewModel.overview || ({}); onRunScanClicked: shell.runScanRequested([]); onFindingSelected: function(findingId) { shell.findingSelected(findingId); shell.navigateRequested("finding_detail") } }
    DiagnosticsPage { id: diagnosticsPage; visible: false; viewModel: shell.shellViewModel.diagnostics || ({}); onStartScanClicked: function(cats) { shell.runScanRequested(cats) }; onCancelScanClicked: shell.cancelScanRequested() }
    FindingDetailPage { id: findingDetailPage; visible: false; viewModel: shell.shellViewModel.finding_detail || ({}); onReviewRepairClicked: shell.navigateRequested("repair_review") }
    HardwarePage { id: hardwarePage; visible: false; viewModel: shell.shellViewModel.hardware || ({}) }
    CpuMemoryPage { id: cpuMemoryPage; visible: false; viewModel: shell.shellViewModel.cpu_memory || ({}) }
    GpuDisplayPage { id: gpuDisplayPage; visible: false; viewModel: shell.shellViewModel.gpu_display || ({}) }
    AudioPage { id: audioPage; visible: false; viewModel: shell.shellViewModel.audio || ({}) }
    StoragePage { id: storagePage; visible: false; viewModel: shell.shellViewModel.storage || ({}) }
    NetworkPage { id: networkPage; visible: false; viewModel: shell.shellViewModel.network || ({}) }
    PackagesPage { id: packagesPage; visible: false; viewModel: shell.shellViewModel.packages || ({}) }
    BootKernelPage { id: bootKernelPage; visible: false; viewModel: shell.shellViewModel.boot_kernel || ({}) }
    RepairReviewPage { id: repairReviewPage; visible: false; viewModel: shell.shellViewModel.repair_review || ({}); onProceedToProgress: function(acknowledged, typedPhrase) { shell.repairApprovalSubmitted(acknowledged, typedPhrase); shell.navigateRequested("repair_progress") } }
    RepairProgressPage { id: repairProgressPage; visible: false; viewModel: shell.shellViewModel.repair_progress || ({}) }
    RepairHistoryPage { id: repairHistoryPage; visible: false; viewModel: shell.shellViewModel.repair_history || ({}) }
    ReportsPage { id: reportsPage; visible: false; viewModel: shell.shellViewModel.reports || ({}); onExportClicked: shell.exportReportRequested() }
    SettingsPage { id: settingsPage; visible: false; viewModel: shell.shellViewModel.settings || ({}) }
}
