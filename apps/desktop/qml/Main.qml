import QtQuick
import QtQuick.Controls
import org.linuxdoctor.desktop 1.0

ApplicationWindow {
    id: root
    visible: true
    width: 1280
    height: 800
    minimumWidth: 960
    minimumHeight: 640
    title: qsTr("Linux Doctor")
    color: palette.window

    function parseJsonObject(rawJson) {
        if (!rawJson || typeof rawJson !== "string") {
            return ({})
        }
        try {
            var parsed = JSON.parse(rawJson)
            return (parsed && typeof parsed === "object" && !Array.isArray(parsed)) ? parsed : ({})
        } catch (err) {
            return ({})
        }
    }

    property string lastErrorMessage: ""
    property string pendingSearchQuery: ""

    Timer {
        id: searchDebounce
        interval: 220
        repeat: false
        onTriggered: bridge.search_knowledge(root.pendingSearchQuery)
    }

    LinuxDoctorBridge {
        id: bridge
        onError_occurred: function(message) {
            root.lastErrorMessage = message
        }
    }

    // Backed by the cxx-qt LinuxDoctorBridge over ld-app-service DTOs.
    property var shellViewModel: root.parseJsonObject(bridge.shell_json)
    property string currentPage: bridge.current_page

    Component.onCompleted: bridge.refresh_snapshot()

    AppShell {
        anchors.fill: parent
        shellViewModel: root.shellViewModel
        currentPage: root.currentPage
        isScanning: bridge.is_scanning
        isRepairing: bridge.is_repairing
        statusMessage: bridge.status_message
        searchResults: root.parseJsonObject(bridge.search_results_json)
        reportPreview: root.parseJsonObject(bridge.report_preview_json)
        approvalMessage: bridge.approval_message
        errorMessage: root.lastErrorMessage

        Accessible.role: Accessible.Window
        Accessible.name: qsTr("Linux Doctor Desktop")
        Accessible.description: qsTr("Evidence-led Linux diagnostics and guided repair desktop shell")

        onNavigateRequested: function(pageId) {
            bridge.navigate(pageId)
        }
        onFindingSelected: function(findingId) {
            bridge.select_finding(findingId)
        }
        onReviewRepairRequested: function(pbId) {
            bridge.select_repair_playbook(pbId)
        }
        onCancelRepairRequested: bridge.cancel_repair()
        onRepairApprovalSubmitted: function(acknowledged, typedPhrase) {
            bridge.submit_repair_approval(acknowledged, typedPhrase)
        }
        onRunScanRequested: function(categories) {
            root.lastErrorMessage = ""
            var csv = Array.isArray(categories) ? categories.join(",") : ""
            bridge.run_scan(csv)
        }
        onCancelScanRequested: bridge.cancel_scan()
        onExportReportRequested: {
            root.lastErrorMessage = ""
            bridge.export_report_preview()
        }
        onSaveReportRequested: {
            root.lastErrorMessage = ""
            bridge.save_report_preview()
        }
        onSaveSettingRequested: function(key, valueJson) {
            root.lastErrorMessage = ""
            bridge.save_setting(key, valueJson)
        }
        onSearchQueryChanged: {
            var q = searchQuery || ""
            root.pendingSearchQuery = q
            if (q.trim() === "") {
                searchDebounce.stop()
                bridge.search_knowledge("")
            } else {
                searchDebounce.restart()
            }
        }
        onDismissErrorRequested: root.lastErrorMessage = ""
        onClearSearchResultsRequested: {
            searchDebounce.stop()
            root.pendingSearchQuery = ""
            bridge.search_knowledge("")
        }
    }
}
