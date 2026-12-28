import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ScrollView {
    id: page
    property var viewModel: ({})

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("Network")
    Accessible.description: qsTr("Network interface inventory, route table status, DNS status, and redaction notice")

    ColumnLayout {
        width: page.availableWidth
        spacing: 12

        Label { text: qsTr("Network"); font.pixelSize: 24; font.bold: true; Accessible.role: Accessible.Heading; Accessible.name: qsTr("Network") }
        Label { text: page.viewModel.redaction_notice || ""; wrapMode: Text.WordWrap; Layout.fillWidth: true }
        MetricCard { Layout.fillWidth: true; metricTitle: qsTr("Interface Count"); metric: page.viewModel.interface_count || ({}) }
        MetricCard { Layout.fillWidth: true; metricTitle: qsTr("Route Table"); metric: page.viewModel.route_table || ({}) }
        MetricCard { Layout.fillWidth: true; metricTitle: qsTr("DNS Status"); metric: page.viewModel.dns_status || ({}) }
        Label {
            text: qsTr("Interfaces: %1").arg((page.viewModel.interfaces && page.viewModel.interfaces.length > 0) ? page.viewModel.interfaces.join(", ") : qsTr("Unavailable"))
            wrapMode: Text.WordWrap
        }
    }
}
