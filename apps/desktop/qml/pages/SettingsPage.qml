import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

ScrollView {
    id: page
    property var viewModel: ({})

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("Settings")
    Accessible.description: qsTr("Privacy controls, retention windows, update channel, and runtime status")

    ColumnLayout {
        width: page.availableWidth
        spacing: 12

        Label { text: qsTr("Settings"); font.pixelSize: 24; font.bold: true; Accessible.role: Accessible.Heading; Accessible.name: qsTr("Settings") }
        Label { text: qsTr("Strict redaction: %1").arg(page.viewModel.strict_redaction ? qsTr("Enabled") : qsTr("Disabled")) }
        Label { text: qsTr("Telemetry opt-in: %1").arg(page.viewModel.telemetry_enabled ? qsTr("Enabled") : qsTr("Disabled")) }
        Label { text: qsTr("Remote knowledge: %1").arg(page.viewModel.remote_knowledge_enabled ? qsTr("Enabled") : qsTr("Disabled")) }
        Label { text: qsTr("Remote AI: %1").arg(page.viewModel.remote_ai_enabled ? qsTr("Enabled") : qsTr("Disabled")) }
        Label { text: qsTr("Raw evidence retention: %1 days").arg(page.viewModel.raw_evidence_retention_days || 30) }
        Label { text: qsTr("Audit retention: %1 days (minimum 180)").arg(page.viewModel.audit_retention_days || 180) }
        Label { text: qsTr("Update channel: %1").arg(page.viewModel.update_channel || "stable") }
        Label { text: page.viewModel.ui_runtime_status || ""; wrapMode: Text.WordWrap; Layout.fillWidth: true }
    }
}
