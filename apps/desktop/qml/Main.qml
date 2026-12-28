import QtQuick
import QtQuick.Controls

ApplicationWindow {
    id: root
    visible: true
    width: 1280
    height: 800
    minimumWidth: 960
    minimumHeight: 640
    title: qsTr("Linux Doctor")

    // Provided by the future cxx-qt bridge backed exclusively by ld-app-service DTOs.
    property var shellViewModel: ({})
    property string currentPage: "overview"

    Accessible.role: Accessible.Window
    Accessible.name: qsTr("Linux Doctor Desktop")
    Accessible.description: qsTr("Evidence-led Linux diagnostics and guided repair desktop shell")

    AppShell {
        anchors.fill: parent
        shellViewModel: root.shellViewModel
        currentPage: root.currentPage
        onNavigateRequested: function(pageId) {
            root.currentPage = pageId
        }
    }
}
