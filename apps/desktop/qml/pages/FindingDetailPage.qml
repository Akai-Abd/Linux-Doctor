import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ScrollView {
    id: page
    property var theme: null
    property var viewModel: ({})
    property var allFindings: []
    property var correlations: ({})
    property var recommendations: ({})
    signal reviewRepairClicked(string playbookId)
    signal findingSelected(string findingId)
    signal backToOverviewClicked()

    readonly property string activeFindingId: (page.viewModel && page.viewModel.header && page.viewModel.header.id)
        ? String(page.viewModel.header.id)
        : ""

    readonly property var matchingChains: {
        var chains = (page.correlations && Array.isArray(page.correlations.chains)) ? page.correlations.chains : []
        if (!page.activeFindingId) return []
        var out = []
        for (var i = 0; i < chains.length; i++) {
            var ids = chains[i] && Array.isArray(chains[i].supporting_finding_ids) ? chains[i].supporting_finding_ids : []
            if (ids.indexOf(page.activeFindingId) >= 0) {
                out.push(chains[i])
            }
        }
        return out
    }

    readonly property var matchingRecBundle: {
        var bundles = (page.recommendations && Array.isArray(page.recommendations.finding_recommendations))
            ? page.recommendations.finding_recommendations
            : []
        if (!page.activeFindingId) return null
        for (var i = 0; i < bundles.length; i++) {
            if (bundles[i] && String(bundles[i].target_id || "") === page.activeFindingId) {
                return bundles[i]
            }
        }
        return null
    }

    function currentFindingIndex() {
        var list = Array.isArray(page.allFindings) ? page.allFindings : []
        for (var i = 0; i < list.length; i++) {
            if (list[i] && String(list[i].id || "") === page.activeFindingId) {
                return i
            }
        }
        return -1
    }

    Accessible.role: Accessible.Pane
    Accessible.name: qsTr("Finding detail")
    Accessible.description: qsTr("Inspect evidence, explanation, limitations, correlations, recommendations, and repair review options")

    ColumnLayout {
        width: page.availableWidth
        spacing: 16

        RowLayout {
            Layout.fillWidth: true
            spacing: 10

            Button {
                text: qsTr("← Back to Overview")
                activeFocusOnTab: true
                onClicked: page.backToOverviewClicked()
                Accessible.name: qsTr("Back to Overview")
            }

            ComboBox {
                id: findingPicker
                visible: Array.isArray(page.allFindings) && page.allFindings.length > 1
                Layout.fillWidth: true
                model: page.allFindings || []
                textRole: "title"
                currentIndex: page.currentFindingIndex()
                activeFocusOnTab: true
                onActivated: function(idx) {
                    var item = page.allFindings && page.allFindings[idx] ? page.allFindings[idx] : null
                    findingPicker.currentIndex = Qt.binding(function() { return page.currentFindingIndex() })
                    if (item && item.id && String(item.id) !== page.activeFindingId) {
                        page.findingSelected(String(item.id))
                    }
                }
                Accessible.name: qsTr("Switch inspected finding")
            }
        }

        FindingHeader {
            Layout.fillWidth: true
            theme: page.theme
            headerDto: page.viewModel.header || ({})
        }

        ExplanationPanel {
            Layout.fillWidth: true
            theme: page.theme
            explanation: page.viewModel.explanation || ""
            limitations: page.viewModel.limitations || []
        }

        EvidenceTable {
            Layout.fillWidth: true
            theme: page.theme
            evidence: page.viewModel.evidence || []
        }

        RepairOptionList {
            Layout.fillWidth: true
            theme: page.theme
            remediationIds: page.viewModel.remediation_ids || []
            availabilityNote: page.viewModel.repair_availability_note || ""
            onReviewRequested: function(pbId) { page.reviewRepairClicked(pbId) }
        }

        Frame {
            visible: page.matchingChains.length > 0
            Layout.fillWidth: true
            padding: 14
            background: Rectangle {
                color: page.theme ? page.theme.bgCard : palette.base
                border.color: page.theme ? page.theme.border : palette.mid
                border.width: 1
                radius: page.theme ? page.theme.radiusMd : 8
            }
            Accessible.role: Accessible.Pane
            Accessible.name: qsTr("Related root-cause correlations")

            contentItem: ColumnLayout {
                spacing: 8
                Label {
                    text: qsTr("Related Correlations (Deterministic Offline Hypothesis)")
                    font.bold: true
                    font.pixelSize: 14
                    color: page.theme ? page.theme.textPrimary : palette.windowText
                    wrapMode: Text.WordWrap
                    Layout.fillWidth: true
                }
                Label {
                    visible: Boolean(page.correlations && page.correlations.causation_disclaimer)
                    text: (page.correlations && page.correlations.causation_disclaimer) ? page.correlations.causation_disclaimer : ""
                    font.pixelSize: 11
                    color: page.theme ? page.theme.textMuted : palette.windowText
                    wrapMode: Text.WordWrap
                    Layout.fillWidth: true
                }
                Repeater {
                    model: page.matchingChains
                    ColumnLayout {
                        required property var modelData
                        Layout.fillWidth: true
                        spacing: 4
                        RowLayout {
                            Layout.fillWidth: true
                            spacing: 8
                            RiskBadge {
                                theme: page.theme
                                labelText: modelData.severity_label || qsTr("Info")
                                iconToken: modelData.severity_icon || "info-circle"
                            }
                            Label {
                                text: modelData.title || ""
                                font.bold: true
                                font.pixelSize: 13
                                color: page.theme ? page.theme.textPrimary : palette.windowText
                                wrapMode: Text.WordWrap
                                Layout.fillWidth: true
                            }
                        }
                        Label {
                            text: modelData.root_hypothesis || modelData.summary || ""
                            font.pixelSize: 12
                            color: page.theme ? page.theme.textMuted : palette.windowText
                            wrapMode: Text.WordWrap
                            Layout.fillWidth: true
                        }
                    }
                }
            }
        }

        Frame {
            visible: Boolean(page.matchingRecBundle) && (
                (page.matchingRecBundle.articles || []).length > 0
                || (page.matchingRecBundle.recovery_guides || []).length > 0
                || (page.matchingRecBundle.playbooks || []).length > 0
            )
            Layout.fillWidth: true
            padding: 14
            background: Rectangle {
                color: page.theme ? page.theme.bgCard : palette.base
                border.color: page.theme ? page.theme.border : palette.mid
                border.width: 1
                radius: page.theme ? page.theme.radiusMd : 8
            }
            Accessible.role: Accessible.Pane
            Accessible.name: qsTr("Offline recommendations")

            contentItem: ColumnLayout {
                spacing: 8
                Label {
                    text: qsTr("Offline Recommendations")
                    font.bold: true
                    font.pixelSize: 14
                    color: page.theme ? page.theme.textPrimary : palette.windowText
                }
                Label {
                    visible: Boolean(page.recommendations && page.recommendations.disclaimer)
                    text: (page.recommendations && page.recommendations.disclaimer) ? page.recommendations.disclaimer : ""
                    font.pixelSize: 11
                    color: page.theme ? page.theme.textMuted : palette.windowText
                    wrapMode: Text.WordWrap
                    Layout.fillWidth: true
                }
                Repeater {
                    model: page.matchingRecBundle ? (page.matchingRecBundle.articles || []) : []
                    ColumnLayout {
                        required property var modelData
                        Layout.fillWidth: true
                        spacing: 2
                        Label {
                            text: qsTr("Article: %1").arg(modelData.title || "")
                            font.bold: true
                            font.pixelSize: 12
                            color: page.theme ? page.theme.textPrimary : palette.windowText
                            wrapMode: Text.WordWrap
                            Layout.fillWidth: true
                        }
                        Label {
                            text: modelData.summary || ""
                            font.pixelSize: 12
                            color: page.theme ? page.theme.textMuted : palette.windowText
                            wrapMode: Text.WordWrap
                            Layout.fillWidth: true
                        }
                    }
                }
                Repeater {
                    model: page.matchingRecBundle ? (page.matchingRecBundle.recovery_guides || []) : []
                    ColumnLayout {
                        required property var modelData
                        Layout.fillWidth: true
                        spacing: 2
                        Label {
                            text: qsTr("Recovery Guide: %1").arg(modelData.title || "")
                            font.bold: true
                            font.pixelSize: 12
                            color: page.theme ? page.theme.textPrimary : palette.windowText
                            wrapMode: Text.WordWrap
                            Layout.fillWidth: true
                        }
                        Label {
                            text: modelData.applies_when || ""
                            font.pixelSize: 12
                            color: page.theme ? page.theme.textMuted : palette.windowText
                            wrapMode: Text.WordWrap
                            Layout.fillWidth: true
                        }
                    }
                }
                Repeater {
                    model: page.matchingRecBundle ? (page.matchingRecBundle.playbooks || []) : []
                    RowLayout {
                        required property var modelData
                        Layout.fillWidth: true
                        spacing: 10
                        Label {
                            text: qsTr("Playbook: %1 (%2)").arg(modelData.title || modelData.id || "").arg(modelData.execution_status_label || "")
                            font.pixelSize: 12
                            color: page.theme ? page.theme.textPrimary : palette.windowText
                            wrapMode: Text.WordWrap
                            Layout.fillWidth: true
                        }
                        Button {
                            text: qsTr("Review")
                            activeFocusOnTab: true
                            onClicked: page.reviewRepairClicked(String(modelData.id || ""))
                            Accessible.name: qsTr("Review playbook %1").arg(String(modelData.id || ""))
                        }
                    }
                }
            }
        }
    }
}
