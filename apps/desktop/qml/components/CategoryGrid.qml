import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

GridLayout {
    id: grid
    property var categories: []
    property var selectedCategories: []
    signal categoryToggled(string category, bool enabled)
    columns: 3
    columnSpacing: 8
    rowSpacing: 8

    function isCategorySelected(category) {
        return grid.selectedCategories.indexOf(String(category)) >= 0
    }

    Accessible.role: Accessible.Grouping
    Accessible.name: qsTr("Diagnostic categories")
    Accessible.description: qsTr("Select categories to include in a scoped read-only scan")

    Repeater {
        model: grid.categories || []
        CheckBox {
            text: String(modelData)
            checked: grid.isCategorySelected(modelData)
            activeFocusOnTab: true
            onToggled: grid.categoryToggled(String(modelData), checked)
            Accessible.name: qsTr("Include category %1").arg(String(modelData))
        }
    }
}
