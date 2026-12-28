import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

ScrollView {
    id: page
    property var viewModel: ({})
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
    }
}
