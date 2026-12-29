import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ScrollView {
    id: page
    property var theme: null
    property var viewModel: ({})

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("GPU and Display")
    Accessible.description: qsTr("DRM devices, bound drivers, display topology, and unavailable proprietary telemetry notices")

    ColumnLayout {
        width: page.availableWidth
        spacing: 14

        Label {
            text: qsTr("GPU & Display")
            font.pixelSize: 22
            font.bold: true
            color: page.theme ? page.theme.textPrimary : palette.windowText
            Accessible.role: Accessible.Heading
            Accessible.name: qsTr("GPU and Display")
        }
        GridLayout {
            Layout.fillWidth: true
            columns: page.availableWidth >= 560 ? 2 : 1
            columnSpacing: 12
            rowSpacing: 12
            MetricCard { Layout.fillWidth: true; theme: page.theme; metricTitle: qsTr("GPU Devices"); metric: page.viewModel.device_count || ({}) }
            MetricCard { Layout.fillWidth: true; theme: page.theme; metricTitle: qsTr("Unbound Cards"); metric: page.viewModel.unbound_card_count || ({}) }
            MetricCard { Layout.fillWidth: true; theme: page.theme; metricTitle: qsTr("Display Topology"); metric: page.viewModel.display_topology || ({}) }
            MetricCard { Layout.fillWidth: true; theme: page.theme; metricTitle: qsTr("Proprietary Telemetry"); metric: page.viewModel.proprietary_telemetry || ({}) }
        }
        Frame {
            Layout.fillWidth: true
            padding: 12
            background: Rectangle {
                color: page.theme ? page.theme.bgSubtle : palette.alternateBase
                border.color: page.theme ? page.theme.border : palette.mid
                border.width: 1
                radius: page.theme ? page.theme.radiusSm : 6
            }
            contentItem: Label {
                text: qsTr("Bound drivers: %1").arg((page.viewModel.bound_drivers && page.viewModel.bound_drivers.length > 0) ? page.viewModel.bound_drivers.join(", ") : qsTr("Unavailable"))
                font.pixelSize: 12
                color: page.theme ? page.theme.textMuted : palette.windowText
                wrapMode: Text.WordWrap
                Layout.fillWidth: true
            }
        }
    }
}
