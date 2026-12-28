import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ScrollView {
    id: page
    property var viewModel: ({})

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("Storage")
    Accessible.description: qsTr("Read-only filesystem mount inventory, capacity status, and SMART availability")

    ColumnLayout {
        width: page.availableWidth
        spacing: 12

        Label { text: qsTr("Storage"); font.pixelSize: 24; font.bold: true; Accessible.role: Accessible.Heading; Accessible.name: qsTr("Storage") }
        Label { text: page.viewModel.safety_notice || ""; wrapMode: Text.WordWrap; Layout.fillWidth: true }
        MetricCard { Layout.fillWidth: true; metricTitle: qsTr("Mount Count"); metric: page.viewModel.mount_count || ({}) }
        MetricCard { Layout.fillWidth: true; metricTitle: qsTr("Capacity Status"); metric: page.viewModel.capacity_status || ({}) }
        MetricCard { Layout.fillWidth: true; metricTitle: qsTr("SMART Status"); metric: page.viewModel.smart_status || ({}) }
        Label {
            text: qsTr("Read-only mounts: %1").arg((page.viewModel.readonly_mounts && page.viewModel.readonly_mounts.length > 0) ? page.viewModel.readonly_mounts.join(", ") : qsTr("None detected"))
            wrapMode: Text.WordWrap
        }
    }
}
