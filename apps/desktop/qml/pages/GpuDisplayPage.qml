import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ScrollView {
    id: page
    property var viewModel: ({})

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("GPU and Display")
    Accessible.description: qsTr("DRM devices, bound drivers, display topology, and unavailable proprietary telemetry notices")

    ColumnLayout {
        width: page.availableWidth
        spacing: 12

        Label { text: qsTr("GPU & Display"); font.pixelSize: 24; font.bold: true; Accessible.role: Accessible.Heading; Accessible.name: qsTr("GPU and Display") }
        MetricCard { Layout.fillWidth: true; metricTitle: qsTr("GPU Devices"); metric: page.viewModel.device_count || ({}) }
        MetricCard { Layout.fillWidth: true; metricTitle: qsTr("Unbound Cards"); metric: page.viewModel.unbound_card_count || ({}) }
        MetricCard { Layout.fillWidth: true; metricTitle: qsTr("Display Topology"); metric: page.viewModel.display_topology || ({}) }
        MetricCard { Layout.fillWidth: true; metricTitle: qsTr("Proprietary Telemetry"); metric: page.viewModel.proprietary_telemetry || ({}) }
        Label {
            text: qsTr("Bound drivers: %1").arg((page.viewModel.bound_drivers && page.viewModel.bound_drivers.length > 0) ? page.viewModel.bound_drivers.join(", ") : qsTr("Unavailable"))
            wrapMode: Text.WordWrap
        }
    }
}
