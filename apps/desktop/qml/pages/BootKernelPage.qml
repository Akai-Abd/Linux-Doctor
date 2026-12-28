import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ScrollView {
    id: page
    property var viewModel: ({})

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("Boot and Kernel")
    Accessible.description: qsTr("Kernel release, architecture, init system, boot entries, and safety notice")

    ColumnLayout {
        width: page.availableWidth
        spacing: 12

        Label { text: qsTr("Boot & Kernel"); font.pixelSize: 24; font.bold: true; Accessible.role: Accessible.Heading; Accessible.name: qsTr("Boot and Kernel") }
        Label { text: page.viewModel.safety_notice || ""; wrapMode: Text.WordWrap; Layout.fillWidth: true }
        MetricCard { Layout.fillWidth: true; metricTitle: qsTr("Kernel Release"); metric: page.viewModel.kernel_release || ({}) }
        MetricCard { Layout.fillWidth: true; metricTitle: qsTr("Architecture"); metric: page.viewModel.architecture || ({}) }
        MetricCard { Layout.fillWidth: true; metricTitle: qsTr("Init System"); metric: page.viewModel.init_system || ({}) }
        MetricCard { Layout.fillWidth: true; metricTitle: qsTr("Boot Entries"); metric: page.viewModel.boot_entries || ({}) }
        MetricCard { Layout.fillWidth: true; metricTitle: qsTr("Kernel Modules"); metric: page.viewModel.module_status || ({}) }
    }
}
