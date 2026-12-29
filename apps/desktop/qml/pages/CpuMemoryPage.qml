import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ScrollView {
    id: page
    property var theme: null
    property var viewModel: ({})

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("CPU and Memory")
    Accessible.description: qsTr("CPU model, logical cores, memory, swap, pressure indicators, and sampling provenance")

    ColumnLayout {
        width: page.availableWidth
        spacing: 14

        Label {
            text: qsTr("CPU & Memory")
            font.pixelSize: 22
            font.bold: true
            color: page.theme ? page.theme.textPrimary : palette.windowText
            Accessible.role: Accessible.Heading
            Accessible.name: qsTr("CPU and Memory")
        }
        GridLayout {
            Layout.fillWidth: true
            columns: page.availableWidth >= 560 ? 2 : 1
            columnSpacing: 12
            rowSpacing: 12
            MetricCard { Layout.fillWidth: true; theme: page.theme; metricTitle: qsTr("CPU Model"); metric: page.viewModel.cpu_model || ({}) }
            MetricCard { Layout.fillWidth: true; theme: page.theme; metricTitle: qsTr("Logical Cores"); metric: page.viewModel.logical_cores || ({}) }
            MetricCard { Layout.fillWidth: true; theme: page.theme; metricTitle: qsTr("Total Memory"); metric: page.viewModel.memory_total || ({}) }
            MetricCard { Layout.fillWidth: true; theme: page.theme; metricTitle: qsTr("Available Memory"); metric: page.viewModel.memory_available || ({}) }
            MetricCard { Layout.fillWidth: true; theme: page.theme; metricTitle: qsTr("Swap Total"); metric: page.viewModel.swap_total || ({}) }
            MetricCard { Layout.fillWidth: true; theme: page.theme; metricTitle: qsTr("Swap Free"); metric: page.viewModel.swap_free || ({}) }
            MetricCard { Layout.fillWidth: true; theme: page.theme; metricTitle: qsTr("Pressure Indicators"); metric: page.viewModel.pressure_indicator || ({}) }
            MetricCard { Layout.fillWidth: true; theme: page.theme; metricTitle: qsTr("Usage History"); metric: page.viewModel.usage_history_status || ({}) }
        }
    }
}
