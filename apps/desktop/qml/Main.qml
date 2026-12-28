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

    function parseShellViewModel(rawJson) {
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

    LinuxDoctorBridge {
        id: bridge
    }

    // Backed by the cxx-qt LinuxDoctorBridge over ld-app-service DTOs.
    property var shellViewModel: root.parseShellViewModel(bridge.shell_json)
    property string currentPage: bridge.current_page

    Component.onCompleted: bridge.refresh_snapshot()

    AppShell {
        anchors.fill: parent
        shellViewModel: root.shellViewModel
        currentPage: root.currentPage

        Accessible.role: Accessible.Window
        Accessible.name: qsTr("Linux Doctor Desktop")
        Accessible.description: qsTr("Evidence-led Linux diagnostics and guided repair desktop shell")

        onNavigateRequested: function(pageId) {
            bridge.navigate(pageId)
        }
        onFindingSelected: function(findingId) {
            bridge.select_finding(findingId)
        }
        onRepairApprovalSubmitted: function(acknowledged, typedPhrase) {
            bridge.submit_repair_approval(acknowledged, typedPhrase)
        }
        onRunScanRequested: function(categories) {
            var csv = Array.isArray(categories) ? categories.join(",") : ""
            bridge.run_scan(csv)
        }
        onCancelScanRequested: bridge.cancel_scan()
        onExportReportRequested: bridge.export_report_preview()
        onSearchQueryChanged: bridge.search_knowledge(searchQuery)
    }
}
