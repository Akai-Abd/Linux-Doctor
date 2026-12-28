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
    property bool isScanning: false
    property bool isRepairing: false
    property string statusMessage: qsTr("Ready")
    property var searchResults: ({})
    property var reportPreview: ({})
    property string approvalMessage: ""
    property string errorMessage: ""

    signal navigateRequested(string pageId)
    signal findingSelected(string findingId)
    signal reviewRepairRequested(string playbookId)
    signal cancelRepairRequested()
    signal repairApprovalSubmitted(bool acknowledged, string typedPhrase)
    signal runScanRequested(var categories)
    signal cancelScanRequested()
    signal exportReportRequested()
    signal dismissErrorRequested()
    signal clearSearchResultsRequested()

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

        Frame {
            visible: shell.errorMessage !== ""
            Layout.fillWidth: true
            Layout.leftMargin: 12
            Layout.rightMargin: 12
            Layout.topMargin: 8

            Accessible.role: Accessible.AlertMessage
            Accessible.name: qsTr("Error notification")
            Accessible.description: shell.errorMessage

            background: Rectangle {
                color: palette.window
                border.color: "#d9534f"
                border.width: 2
                radius: 4
            }

            contentItem: RowLayout {
                spacing: 12

                Label {
                    text: qsTr("Error: %1").arg(shell.errorMessage)
                    wrapMode: Text.WordWrap
                    font.bold: true
                    Layout.fillWidth: true
                    Accessible.role: Accessible.StaticText
                    Accessible.name: qsTr("Error: %1").arg(shell.errorMessage)
                }

                Button {
                    text: qsTr("Dismiss")
                    activeFocusOnTab: true
                    onClicked: shell.dismissErrorRequested()
                    Accessible.name: qsTr("Dismiss error message")
                }
            }
        }

        Frame {
            visible: shell.searchQuery.trim() !== "" && Object.keys(shell.searchResults).length > 0
            Layout.fillWidth: true
            Layout.leftMargin: 12
            Layout.rightMargin: 12
            Layout.topMargin: 8
            Layout.maximumHeight: 240

            Accessible.role: Accessible.List
            Accessible.name: qsTr("Offline knowledge search results")

            contentItem: ColumnLayout {
                spacing: 8

                RowLayout {
                    Layout.fillWidth: true
                    spacing: 12

                    Label {
                        text: qsTr("Offline search (%1 match(es))").arg(shell.searchResults.total_matches || 0)
                        font.bold: true
                        Layout.fillWidth: true
                        Accessible.role: Accessible.Heading
                        Accessible.name: text
                    }

                    Button {
                        text: qsTr("Close")
                        activeFocusOnTab: true
                        onClicked: {
                            shell.searchQuery = ""
                            shell.clearSearchResultsRequested()
                        }
                        Accessible.name: qsTr("Clear search results")
                    }
                }

                Label {
                    visible: Boolean(shell.searchResults.limitation_note)
                    text: shell.searchResults.limitation_note || ""
                    wrapMode: Text.WordWrap
                    font.pixelSize: 12
                    opacity: 0.8
                    Layout.fillWidth: true
                }

                Label {
                    visible: (shell.searchResults.results || []).length === 0
                    text: qsTr("No offline knowledge matches found for this query.")
                    wrapMode: Text.WordWrap
                    Layout.fillWidth: true
                }

                ScrollView {
                    id: searchScroll
                    visible: (shell.searchResults.results || []).length > 0
                    Layout.fillWidth: true
                    Layout.preferredHeight: Math.min(150, (shell.searchResults.results || []).length * 76)
                    Layout.maximumHeight: 150
                    clip: true

                    ColumnLayout {
                        width: searchScroll.availableWidth
                        spacing: 8

                        Repeater {
                            model: shell.searchResults.results || []

                            ColumnLayout {
                                id: resultItem
                                required property var modelData
                                Layout.fillWidth: true
                                spacing: 2

                                Label {
                                    text: resultItem.modelData.title || qsTr("Untitled entry")
                                    font.bold: true
                                    wrapMode: Text.WordWrap
                                    Layout.fillWidth: true
                                }

                                Label {
                                    text: qsTr("%1 • %2 • Matches: %3")
                                        .arg(resultItem.modelData.source_label || qsTr("Local"))
                                        .arg(resultItem.modelData.review_status_label || qsTr("Unverified"))
                                        .arg(resultItem.modelData.match_count || 0)
                                    font.pixelSize: 12
                                    opacity: 0.8
                                    wrapMode: Text.WordWrap
                                    Layout.fillWidth: true
                                }

                                Label {
                                    visible: Boolean(resultItem.modelData.summary)
                                    text: resultItem.modelData.summary || ""
                                    wrapMode: Text.WordWrap
                                    Layout.fillWidth: true
                                }

                                Label {
                                    visible: Boolean(resultItem.modelData.risk_notice)
                                    text: qsTr("Warning: %1").arg(resultItem.modelData.risk_notice || "")
                                    wrapMode: Text.WordWrap
                                    font.bold: true
                                    Layout.fillWidth: true
                                }

                                Rectangle {
                                    Layout.fillWidth: true
                                    Layout.preferredHeight: 1
                                    color: palette.mid
                                    opacity: 0.5
                                }
                            }
                        }
                    }
                }
            }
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
                Layout.leftMargin: 16
                Layout.rightMargin: 16
                Layout.topMargin: 12
                Layout.bottomMargin: 12
                initialItem: overviewPage
                clip: true

                Accessible.role: Accessible.Pane
                Accessible.name: qsTr("Active page view")
                Accessible.description: qsTr("Displays the currently selected Linux Doctor screen")
            }
        }

        Frame {
            Layout.fillWidth: true
            padding: 6

            Accessible.role: Accessible.StatusBar
            Accessible.name: qsTr("Application status")

            contentItem: RowLayout {
                spacing: 10

                BusyIndicator {
                    running: shell.isScanning
                    visible: shell.isScanning
                    implicitWidth: 16
                    implicitHeight: 16
                    Accessible.name: qsTr("Scan in progress")
                }

                Label {
                    text: shell.statusMessage || qsTr("Ready")
                    elide: Text.ElideRight
                    Layout.fillWidth: true
                    Accessible.role: Accessible.StaticText
                    Accessible.name: qsTr("Status: %1").arg(shell.statusMessage || qsTr("Ready"))
                }

                Button {
                    visible: shell.isScanning
                    text: qsTr("Cancel scan")
                    activeFocusOnTab: true
                    onClicked: shell.cancelScanRequested()
                    Accessible.name: qsTr("Cancel active diagnostic scan")
                }
            }
        }
    }

    OverviewPage { id: overviewPage; visible: false; viewModel: shell.shellViewModel.overview || ({}); isScanning: shell.isScanning; onRunScanClicked: shell.runScanRequested([]); onFindingSelected: function(findingId) { shell.findingSelected(findingId) } }
    DiagnosticsPage { id: diagnosticsPage; visible: false; viewModel: shell.shellViewModel.diagnostics || ({}); isScanning: shell.isScanning; onStartScanClicked: function(cats) { shell.runScanRequested(cats) }; onCancelScanClicked: shell.cancelScanRequested() }
    FindingDetailPage { id: findingDetailPage; visible: false; viewModel: shell.shellViewModel.finding_detail || ({}); onReviewRepairClicked: function(playbookId) { shell.reviewRepairRequested(playbookId) } }
    HardwarePage { id: hardwarePage; visible: false; viewModel: shell.shellViewModel.hardware || ({}) }
    CpuMemoryPage { id: cpuMemoryPage; visible: false; viewModel: shell.shellViewModel.cpu_memory || ({}) }
    GpuDisplayPage { id: gpuDisplayPage; visible: false; viewModel: shell.shellViewModel.gpu_display || ({}) }
    AudioPage { id: audioPage; visible: false; viewModel: shell.shellViewModel.audio || ({}) }
    StoragePage { id: storagePage; visible: false; viewModel: shell.shellViewModel.storage || ({}) }
    NetworkPage { id: networkPage; visible: false; viewModel: shell.shellViewModel.network || ({}) }
    PackagesPage { id: packagesPage; visible: false; viewModel: shell.shellViewModel.packages || ({}) }
    BootKernelPage { id: bootKernelPage; visible: false; viewModel: shell.shellViewModel.boot_kernel || ({}) }
    RepairReviewPage { id: repairReviewPage; visible: false; viewModel: shell.shellViewModel.repair_review || ({}); approvalMessage: shell.approvalMessage; onProceedToProgress: function(acknowledged, typedPhrase) { shell.repairApprovalSubmitted(acknowledged, typedPhrase) } }
    RepairProgressPage { id: repairProgressPage; visible: false; viewModel: shell.shellViewModel.repair_progress || ({}); isRepairing: shell.isRepairing; onCancelRepairClicked: shell.cancelRepairRequested() }
    RepairHistoryPage { id: repairHistoryPage; visible: false; viewModel: shell.shellViewModel.repair_history || ({}) }
    ReportsPage { id: reportsPage; visible: false; viewModel: shell.shellViewModel.reports || ({}); reportPreview: shell.reportPreview; onExportClicked: shell.exportReportRequested() }
    SettingsPage { id: settingsPage; visible: false; viewModel: shell.shellViewModel.settings || ({}) }
}
