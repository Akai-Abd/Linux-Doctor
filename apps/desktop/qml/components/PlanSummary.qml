import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

Frame {
    id: summary
    property var theme: null
    property var plan: ({})
    padding: 14

    background: Rectangle {
        color: summary.theme ? summary.theme.bgCard : palette.base
        border.color: summary.theme ? summary.theme.border : palette.mid
        border.width: 1
        radius: summary.theme ? summary.theme.radiusMd : 8
    }

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("Repair plan summary")
    Accessible.description: qsTr("Displays playbook title, version, description, and reboot requirement")

    contentItem: ColumnLayout {
        spacing: 6
        Label { text: summary.plan.title || qsTr("No repair plan selected"); font.bold: true; font.pixelSize: 17; color: summary.theme ? summary.theme.textPrimary : palette.windowText }
        Label { text: summary.plan.description || qsTr("Select a compatible playbook from Finding detail to inspect steps."); font.pixelSize: 13; color: summary.theme ? summary.theme.textMuted : palette.windowText; wrapMode: Text.WordWrap; Layout.fillWidth: true }
        Label { text: summary.plan.requires_reboot ? qsTr("Reboot required after verification.") : qsTr("Reboot not expected."); font.pixelSize: 12; color: summary.theme ? summary.theme.textMuted : palette.windowText }
    }
}
