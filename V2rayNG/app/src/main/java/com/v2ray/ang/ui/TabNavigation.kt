package com.v2ray.ang.ui

/**
 * How MainActivity moves between its four tabs, whichever form that takes on screen: the floating
 * dock on narrow windows ([FloatingDockController]), the navigation rail on wide ones
 * ([NavRailController]). Destinations are the R.id.nav_* ids; setting [selectedItemId] selects
 * one and reports it to the listener the implementation was built with.
 */
interface TabNavigation {
    var selectedItemId: Int
}
