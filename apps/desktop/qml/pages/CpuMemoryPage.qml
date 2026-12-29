import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ScrollView {
    id: page
    property var theme: null
    property var viewModel: ({})

    function formatBytesMetric(metric) {
        if (!metric || metric.state !== "available") {
            return metric || ({})
        }
        var raw = Number(metric.value)
        if (!isFinite(raw) || raw < 0) {
            return metric
        }
        var units = ["B", "KiB", "MiB", "GiB", "TiB"]
        var value = raw
        var idx = 0
        while (value >= 1024 && idx < units.length - 1) {
            value /= 1024
            idx += 1
        }
        var display = idx === 0 ? String(Math.round(value)) : value.toFixed(2)
        return {
            state: "available",
            value: display,
            unit: units[idx],
            sampling: qsTr("%1 bytes (%2)").arg(String(metric.value)).arg(metric.sampling || "instantaneous")
        }
    }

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
            MetricCard { Layout.fillWidth: true; theme: page.theme; metricTitle: qsTr("Total Memory"); metric: page.formatBytesMetric(page.viewModel.memory_total) }
            MetricCard { Layout.fillWidth: true; theme: page.theme; metricTitle: qsTr("Available Memory"); metric: page.formatBytesMetric(page.viewModel.memory_available) }
            MetricCard { Layout.fillWidth: true; theme: page.theme; metricTitle: qsTr("Swap Total"); metric: page.formatBytesMetric(page.viewModel.swap_total) }
            MetricCard { Layout.fillWidth: true; theme: page.theme; metricTitle: qsTr("Swap Free"); metric: page.formatBytesMetric(page.viewModel.swap_free) }
            MetricCard { Layout.fillWidth: true; theme: page.theme; metricTitle: qsTr("Pressure Indicators"); metric: page.viewModel.pressure_indicator || ({}) }
            MetricCard { Layout.fillWidth: true; theme: page.theme; metricTitle: qsTr("Usage History"); metric: page.viewModel.usage_history_status || ({}) }
        }
    }
}
