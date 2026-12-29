import QtQuick
import QtQuick.Controls

TextField {
    id: searchField
    property var theme: null
    placeholderText: qsTr("Search offline knowledge and findings...")
    placeholderTextColor: searchField.theme ? searchField.theme.textMuted : Qt.rgba(palette.text.r, palette.text.g, palette.text.b, 0.6)
    color: searchField.theme ? searchField.theme.textPrimary : palette.text
    font.pixelSize: 13
    implicitHeight: 34
    leftPadding: 10
    rightPadding: 10
    activeFocusOnTab: true
    signal queryChanged(string query)

    background: Rectangle {
        radius: searchField.theme ? searchField.theme.radiusSm : 6
        color: searchField.theme ? searchField.theme.bgCard : palette.base
        border.color: searchField.activeFocus
            ? (searchField.theme ? searchField.theme.accent : palette.highlight)
            : (searchField.theme ? searchField.theme.border : palette.mid)
        border.width: searchField.activeFocus ? 2 : 1
    }

    onTextChanged: searchField.queryChanged(text)
    Keys.onEscapePressed: text = ""

    Accessible.role: Accessible.EditableText
    Accessible.name: qsTr("Global search")
    Accessible.description: qsTr("Search offline knowledge articles, recovery guides, diagnostic findings, and cached articles")
}
