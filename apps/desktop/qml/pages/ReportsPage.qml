import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

ScrollView {
    id: page
    property var viewModel: ({})
    property var reportPreview: ({})
    readonly property bool hasPreview: Boolean(page.reportPreview && page.reportPreview.scan_id)
    signal exportClicked()

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("Reports")
    Accessible.description: qsTr("Preview automatically redacted diagnostic reports before exporting or sharing")

    ColumnLayout {
        width: page.availableWidth
        spacing: 12

        Label { text: qsTr("Reports"); font.pixelSize: 24; font.bold: true; Accessible.role: Accessible.Heading; Accessible.name: qsTr("Reports") }
        Label { text: page.viewModel.redaction_summary || ""; wrapMode: Text.WordWrap; Layout.fillWidth: true }
        Label { text: page.viewModel.auto_upload_enabled ? qsTr("Opt-in upload enabled") : qsTr("Automatic upload is disabled (offline-first default).") }

        Button {
            text: qsTr("Export redacted preview")
            activeFocusOnTab: true
            enabled: Boolean(page.viewModel.preview)
            onClicked: page.exportClicked()
            Accessible.name: qsTr("Export redacted diagnostic report preview")
        }

        Frame {
            visible: page.hasPreview
            Layout.fillWidth: true
            Accessible.role: Accessible.Pane
            Accessible.name: qsTr("Generated redacted report preview")
            contentItem: ColumnLayout {
                spacing: 10

                Label {
                    text: qsTr("Scan %1 • Findings: %2 • Evidence: %3 • Excluded: %4 • Redacted home paths: %5, IPs: %6, MACs: %7, secrets: %8")
                        .arg(page.reportPreview.scan_id || "")
                        .arg((page.reportPreview.findings_json || []).length)
                        .arg((page.reportPreview.evidence_json || []).length)
                        .arg(page.reportPreview.excluded_evidence_count || 0)
                        .arg(page.reportPreview.redacted_home_paths || 0)
                        .arg(page.reportPreview.redacted_ip_addresses || 0)
                        .arg(page.reportPreview.redacted_mac_addresses || 0)
                        .arg(page.reportPreview.redacted_secrets || 0)
                    wrapMode: Text.WordWrap
                    Layout.fillWidth: true
                    font.bold: true
                }

                ScrollView {
                    Layout.fillWidth: true
                    Layout.minimumHeight: 240
                    Layout.preferredHeight: 320
                    clip: true

                    TextArea {
                        readOnly: true
                        selectByMouse: true
                        wrapMode: Text.WrapAnywhere
                        font.family: "monospace"
                        text: JSON.stringify(page.reportPreview, null, 2)
                        Accessible.role: Accessible.EditableText
                        Accessible.name: qsTr("Redacted report preview JSON")
                    }
                }
            }
        }
    }
}
