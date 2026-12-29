import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

Frame {
    id: summary
    property var theme: null
    property string outcomeLabel: qsTr("Unavailable")
    property string rollbackStatus: qsTr("No backup recorded")
    padding: 14

    background: Rectangle {
        color: summary.theme ? summary.theme.bgCard : palette.base
        border.color: summary.theme ? summary.theme.border : palette.mid
        border.width: 1
        radius: summary.theme ? summary.theme.radiusMd : 8
    }

    Accessible.role: Accessible.StaticText
    Accessible.name: qsTr("Verification summary: %1").arg(summary.outcomeLabel)
    Accessible.description: summary.rollbackStatus

    contentItem: ColumnLayout {
        spacing: 4
        Label { text: qsTr("Outcome"); font.bold: true; font.pixelSize: 12; color: summary.theme ? summary.theme.textMuted : palette.windowText }
        Label { text: summary.outcomeLabel; font.pixelSize: 18; font.weight: Font.Medium; color: summary.theme ? summary.theme.textPrimary : palette.windowText }
        Label { text: summary.rollbackStatus; font.pixelSize: 12; color: summary.theme ? summary.theme.textMuted : palette.windowText; wrapMode: Text.WordWrap; Layout.fillWidth: true }
    }
}
