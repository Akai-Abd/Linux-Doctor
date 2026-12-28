import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ScrollView {
    id: page
    property var viewModel: ({})

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("Audio")
    Accessible.description: qsTr("Audio server status, ALSA card count, and manual verification guidance")

    ColumnLayout {
        width: page.availableWidth
        spacing: 12

        Label { text: qsTr("Audio"); font.pixelSize: 24; font.bold: true; Accessible.role: Accessible.Heading; Accessible.name: qsTr("Audio") }
        MetricCard { Layout.fillWidth: true; metricTitle: qsTr("Audio Server"); metric: page.viewModel.audio_server_status || ({}) }
        MetricCard { Layout.fillWidth: true; metricTitle: qsTr("ALSA Sound Cards"); metric: page.viewModel.alsa_cards_count || ({}) }
        Label { text: page.viewModel.test_guidance || ""; wrapMode: Text.WordWrap; Layout.fillWidth: true }
    }
}
