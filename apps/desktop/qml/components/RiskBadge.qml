import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

// Always communicates risk/severity via text AND icon glyph (never color alone).
Frame {
    id: badge
    property string labelText: qsTr("Unknown")
    property string iconToken: "info-circle"

    function glyphForIcon(token) {
        switch (token) {
        case "shield-check": return "[OK]"
        case "warning-triangle": return "[!]"
        case "alert-octagon": return "[!!]"
        case "danger-stop": return "[STOP]"
        case "flag-low": return "[LOW]"
        default: return "[i]"
        }
    }

    Accessible.role: Accessible.StaticText
    Accessible.name: qsTr("Risk level: %1").arg(badge.labelText)
    Accessible.description: qsTr("Displayed using both icon marker and text label")

    contentItem: RowLayout {
        spacing: 6
        Label {
            text: badge.glyphForIcon(badge.iconToken)
            font.bold: true
            Accessible.ignored: true
        }
        Label {
            text: badge.labelText
            font.bold: true
            Accessible.ignored: true
        }
    }
}
