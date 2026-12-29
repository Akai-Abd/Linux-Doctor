import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

// Enforces separate confirmation step and exact typed phrase for High/Critical plans.
// Fails closed if requiresTypedConfirmation is true and requiredPhrase is empty.
// Resets state whenever planId or requiredPhrase changes. Never offers bulk "fix all".
Frame {
    id: footer
    property var theme: null
    property string planId: ""
    property bool requiresTypedConfirmation: false
    property string requiredPhrase: ""
    property bool requiresSeparateStep: true
    property bool canExecute: false
    property bool isRepairing: false
    property bool acknowledged: false
    property string typedPhrase: ""
    signal approvalSubmitted(bool acknowledged, string typedPhrase)

    padding: 14
    background: Rectangle {
        color: footer.theme ? footer.theme.bgSubtle : palette.alternateBase
        border.color: footer.theme ? footer.theme.border : palette.mid
        border.width: 1
        radius: footer.theme ? footer.theme.radiusMd : 8
    }

    readonly property bool needsPhrase: requiresTypedConfirmation || requiredPhrase !== ""
    readonly property bool phraseSatisfied: !needsPhrase || (requiredPhrase !== "" && typedPhrase.trim() === requiredPhrase)
    readonly property bool canApprove: canExecute && !isRepairing && (!requiresSeparateStep || acknowledged) && phraseSatisfied

    function resetConfirmation() {
        acknowledged = false
        typedPhrase = ""
        if (ackCheckBox) {
            ackCheckBox.checked = Qt.binding(function() { return footer.acknowledged })
        }
        if (phraseField) {
            phraseField.text = Qt.binding(function() { return footer.typedPhrase })
        }
    }

    onPlanIdChanged: resetConfirmation()
    onRequiredPhraseChanged: resetConfirmation()

    Accessible.role: Accessible.Grouping
    Accessible.name: qsTr("Repair approval controls")
    Accessible.description: qsTr("Separate confirmation and exact typed phrase required for high or critical risk repairs")

    contentItem: ColumnLayout {
        spacing: 8

        CheckBox {
            id: ackCheckBox
            text: qsTr("I have reviewed the exact steps, risk, and backup limitations.")
            checked: footer.acknowledged
            enabled: footer.canExecute
            activeFocusOnTab: true
            onCheckedChanged: footer.acknowledged = checked
            contentItem: Label {
                text: ackCheckBox.text
                font.pixelSize: 13
                color: footer.theme
                    ? (ackCheckBox.enabled ? footer.theme.textPrimary : footer.theme.textMuted)
                    : palette.windowText
                verticalAlignment: Text.AlignVCenter
                leftPadding: ackCheckBox.indicator.width + ackCheckBox.spacing
                wrapMode: Text.WordWrap
            }
            Accessible.name: qsTr("Acknowledge repair plan review")
        }

        Label {
            visible: footer.requiresTypedConfirmation && footer.requiredPhrase === ""
            text: qsTr("Approval blocked: required confirmation phrase is unavailable for this high/critical plan.")
            font.bold: true
            color: footer.theme ? footer.theme.errorText : palette.windowText
            wrapMode: Text.WordWrap
            Layout.fillWidth: true
        }

        Label {
            visible: footer.requiredPhrase !== ""
            text: qsTr("Type exactly to confirm: %1").arg(footer.requiredPhrase)
            font.bold: true
            color: footer.theme ? footer.theme.textPrimary : palette.windowText
            wrapMode: Text.WordWrap
            Layout.fillWidth: true
        }

        TextField {
            id: phraseField
            visible: footer.needsPhrase
            enabled: footer.canExecute && footer.requiredPhrase !== ""
            text: footer.typedPhrase
            placeholderText: footer.requiredPhrase
            color: footer.theme ? footer.theme.textPrimary : palette.text
            placeholderTextColor: footer.theme ? footer.theme.textMuted : Qt.rgba(palette.text.r, palette.text.g, palette.text.b, 0.6)
            activeFocusOnTab: true
            Layout.fillWidth: true
            background: Rectangle {
                radius: footer.theme ? footer.theme.radiusSm : 6
                color: footer.theme ? footer.theme.bgCard : palette.base
                border.color: phraseField.activeFocus
                    ? (footer.theme ? footer.theme.accent : palette.highlight)
                    : (footer.theme ? footer.theme.border : palette.mid)
                border.width: phraseField.activeFocus ? 2 : 1
            }
            onTextChanged: footer.typedPhrase = text
            Accessible.role: Accessible.EditableText
            Accessible.name: qsTr("Typed confirmation phrase")
            Accessible.description: qsTr("Must exactly match the displayed confirmation phrase")
        }

        Button {
            text: footer.isRepairing ? qsTr("Repair running…") : qsTr("Submit plan for authorization")
            enabled: footer.canApprove
            activeFocusOnTab: true
            onClicked: footer.approvalSubmitted(footer.acknowledged, footer.typedPhrase)
            Accessible.name: qsTr("Submit repair plan for authorization")
        }
    }
}
