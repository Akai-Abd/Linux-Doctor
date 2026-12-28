import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ScrollView {
    id: page
    property var viewModel: ({})

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("CPU and Memory")
    Accessible.description: qsTr("CPU model, logical cores, memory, swap, pressure indicators, and sampling provenance")

    ColumnLayout {
        width: page.availableWidth
        spacing: 12

        Label { text: qsTr("CPU & Memory"); font.pixelSize: 24; font.bold: true; Accessible.role: Accessible.Heading; Accessible.name: qsTr("CPU and Memory") }
        GridLayout {
            Layout.fillWidth: true
            columns: 2
            columnSpacing: 12
            rowSpacing: 12
            MetricCard { Layout.fillWidth: true; metricTitle: qsTr("CPU Model"); metric: page.viewModel.cpu_model || ({}) }
            MetricCard { Layout.fillWidth: true; metricTitle: qsTr("Logical Cores"); metric: page.viewModel.logical_cores || ({}) }
            MetricCard { Layout.fillWidth: true; metricTitle: qsTr("Total Memory"); metric: page.viewModel.memory_total || ({}) }
            MetricCard { Layout.fillWidth: true; metricTitle: qsTr("Available Memory"); metric: page.viewModel.memory_available || ({}) }
            MetricCard { Layout.fillWidth: true; metricTitle: qsTr("Swap Total"); metric: page.viewModel.swap_total || ({}) }
            MetricCard { Layout.fillWidth: true; metricTitle: qsTr("Swap Free"); metric: page.viewModel.swap_free || ({}) }
            MetricCard { Layout.fillWidth: true; metricTitle: qsTr("Pressure Indicators"); metric: page.viewModel.pressure_indicator || ({}) }
            MetricCard { Layout.fillWidth: true; metricTitle: qsTr("Usage History"); metric: page.viewModel.usage_history_status || ({}) }
        }
    }
}
