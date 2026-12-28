import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ScrollView {
    id: page
    property var viewModel: ({})

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("Packages")
    Accessible.description: qsTr("Detected package managers and transaction preview requirements")

    ColumnLayout {
        width: page.availableWidth
        spacing: 12

        Label { text: qsTr("Packages"); font.pixelSize: 24; font.bold: true; Accessible.role: Accessible.Heading; Accessible.name: qsTr("Packages") }
        Label { text: page.viewModel.preview_notice || ""; wrapMode: Text.WordWrap; Layout.fillWidth: true }
        Label {
            text: qsTr("Detected managers: %1").arg((page.viewModel.detected_managers && page.viewModel.detected_managers.length > 0) ? page.viewModel.detected_managers.join(", ") : qsTr("Unavailable"))
            wrapMode: Text.WordWrap
        }
        MetricCard { Layout.fillWidth: true; metricTitle: qsTr("Broken Dependency Check"); metric: page.viewModel.broken_dependency_status || ({}) }
    }
}
