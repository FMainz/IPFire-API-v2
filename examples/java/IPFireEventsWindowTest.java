/*
#############################################################################
# IPFire API v2 - An API for the IPFire firewall                            #
# Copyright (C) 2026 FMainz                                                 #
#                                                                           #
# SPDX-License-Identifier: GPL-3.0-only                                     #
#                                                                           #
# This program is free software: you can redistribute it and/or modify      #
# it under the terms of the GNU General Public License, version 3,          #
# as published by the Free Software Foundation.                             #
#                                                                           #
# This program is distributed in the hope that it will be useful,           #
# but WITHOUT ANY WARRANTY; without even the implied warranty of            #
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the              #
# GNU General Public License for more details.                              #
#                                                                           #
# You should have received a copy of the GNU General Public License         #
# along with this program. If not, see <https://www.gnu.org/licenses/>.     #
#############################################################################
*/

import java.awt.Component;
import java.awt.Container;
import javax.swing.JCheckBox;
import javax.swing.SwingUtilities;

final class IPFireEventsWindowTest {
    private static JCheckBox findBox(Container container, String label) {
        for (Component component : container.getComponents()) {
            if (component instanceof JCheckBox && ((JCheckBox) component).getText().equals(label)) {
                return (JCheckBox) component;
            }
            if (component instanceof Container) {
                JCheckBox found = findBox((Container) component, label);
                if (found != null) return found;
            }
        }
        return null;
    }

    private static void check(boolean condition, String reason) {
        if (!condition) throw new AssertionError(reason);
    }

    private static boolean shows(IPFireEventsWindow window, String name) {
        return window.showsMessage("{\"event\":\"" + name + "\"}");
    }

    public static void main(String[] args) throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            IPFireEventsWindow window = new IPFireEventsWindow();
            JCheckBox all = findBox(window, "Alle verfügbaren");
            JCheckBox services = findBox(window, "Dienste");
            JCheckBox addons = findBox(window, "Add-ons");
            JCheckBox traffic = findBox(window, "Verkehr");
            JCheckBox network = findBox(window, "Netzwerk");
            JCheckBox vpn = findBox(window, "VPN");
            check(all.isSelected() && shows(window, "future.event"), "Wildcard selected by default");
            services.doClick(0);
            addons.doClick(0);
            check(!all.isSelected() && services.isSelected() && addons.isSelected(), "Independent selection");
            check(shows(window, "services.status") && shows(window, "addons.status"), "Both selected events visible");
            check(!shows(window, "system.info") && !shows(window, "network.conntrack"), "Unselected event hidden");
            network.doClick(0);
            check(shows(window, "network.gateway_latency"), "Gateway latency included in the network filter");
            check(shows(window, "network.conntrack"), "Conntrack included in the network filter");
            vpn.doClick(0);
            check(shows(window, "vpn.openvpn"), "VPN filter");
            traffic.doClick(0);
            check(shows(window, "network.traffic") && shows(window, "red.traffic") && shows(window, "network.traffic_volume"), "Grouped events");
            services.doClick(0);
            check(!shows(window, "services.status") && shows(window, "addons.status"), "Independent deselection");
            check(window.showsMessage("{\"id\":\"watch-all\",\"result\":{\"event\":\"*\"}}"), "Response always visible");
            all.doClick(0);
            check(!services.isSelected() && !addons.isSelected() && !traffic.isSelected() && !network.isSelected() && !vpn.isSelected(), "Wildcard resets individual filters");
            check(shows(window, "system.info") && shows(window, "future.event"), "Wildcard restored");
            all.doClick(0);
            check(!shows(window, "system.info") && window.showsMessage("----- Verbunden -----"), "No events selected; connection messages visible");
        });
        System.out.println("Java event filter tests passed");
    }
}
