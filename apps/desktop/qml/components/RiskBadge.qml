import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

// Always communicates risk/severity via text AND icon glyph (never color alone).
Frame {
    id: badge
    property var theme: null
    property string labelText: qsTr("Unknown")
    property string iconToken: "info-circle"

    padding: 6
    leftPadding: 10
    rightPadding: 10

    readonly property string toneKind: {
        switch (iconToken) {
        case "danger-stop":
        case "alert-octagon":
            return "error"
        case "warning-triangle":
            return "warning"
        case "shield-check":
            return "success"
        default:
            return "info"
        }
    }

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

    readonly property color bgTone: {
        if (!badge.theme) return palette.alternateBase
        if (badge.toneKind === "error") return badge.theme.errorBg
        if (badge.toneKind === "warning") return badge.theme.warningBg
        if (badge.toneKind === "success") return badge.theme.successBg
        return badge.theme.infoBg
    }

    readonly property color borderTone: {
        if (!badge.theme) return palette.mid
        if (badge.toneKind === "error") return badge.theme.errorBorder
        if (badge.toneKind === "warning") return badge.theme.warningBorder
        if (badge.toneKind === "success") return badge.theme.successBorder
        return badge.theme.infoBorder
    }

    readonly property color textTone: {
        if (!badge.theme) return palette.windowText
        if (badge.toneKind === "error") return badge.theme.errorText
        if (badge.toneKind === "warning") return badge.theme.warningText
        if (badge.toneKind === "success") return badge.theme.successText
        return badge.theme.infoText
    }

    background: Rectangle {
        radius: badge.theme ? badge.theme.radiusSm : 6
        color: badge.bgTone
        border.color: badge.borderTone
        border.width: 1
    }

    Accessible.role: Accessible.StaticText
    Accessible.name: qsTr("Risk level: %1").arg(badge.labelText)
    Accessible.description: qsTr("Displayed using both icon marker and text label")

    contentItem: RowLayout {
        spacing: 6
        Label {
            text: badge.glyphForIcon(badge.iconToken)
            font.bold: true
            font.pixelSize: 12
            color: badge.textTone
            Accessible.ignored: true
        }
        Label {
            text: badge.labelText
            font.bold: true
            font.pixelSize: 12
            color: badge.textTone
            Accessible.ignored: true
        }
    }
}
