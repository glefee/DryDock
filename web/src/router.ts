import { createRouter, createWebHistory } from 'vue-router'

import AccessView from './views/AccessView.vue'
import BatchView from './views/BatchView.vue'
import DashboardView from './views/DashboardView.vue'
import ComplianceView from './views/ComplianceView.vue'
import ActivityView from './views/ActivityView.vue'
import AlertsView from './views/AlertsView.vue'
import GroupsView from './views/GroupsView.vue'
import HomeView from './views/HomeView.vue'
import IdentitiesView from './views/IdentitiesView.vue'
import InventoryView from './views/InventoryView.vue'
import LifecycleView from './views/LifecycleView.vue'
import MachineView from './views/MachineView.vue'
import NotFoundView from './views/NotFoundView.vue'
import RemediationView from './views/RemediationView.vue'
import ReportView from './views/ReportView.vue'
import ScanView from './views/ScanView.vue'
import SettingsLayout from './views/SettingsLayout.vue'
import NetworkSettingsView from './views/NetworkSettingsView.vue'
import ComplianceTargetView from './views/ComplianceTargetView.vue'
import AuthenticationView from './views/AuthenticationView.vue'
import LdapView from './views/LdapView.vue'
import MailView from './views/MailView.vue'
import EnrollView from './views/EnrollView.vue'
import LoginView from './views/LoginView.vue'
import SoftwareView from './views/SoftwareView.vue'
import SourcesView from './views/SourcesView.vue'
import TokensView from './views/TokensView.vue'
import FactorsView from './views/FactorsView.vue'
import VulnView from './views/VulnView.vue'
import VulnsView from './views/VulnsView.vue'

export const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/', component: HomeView },
    { path: '/dashboard', component: DashboardView },
    { path: '/activity', component: ActivityView },
    { path: '/activity/alerts', component: AlertsView },
    { path: '/account/tokens', component: TokensView },
    { path: '/account/factors', component: FactorsView },
    { path: '/access', component: AccessView },
    {
      path: '/settings',
      component: SettingsLayout,
      children: [
        { path: '', redirect: '/settings/network' },
        { path: 'network', component: NetworkSettingsView },
        { path: 'compliance', component: ComplianceTargetView },
        { path: 'authentication', component: AuthenticationView },
        { path: 'authentication/ldap', component: LdapView },
        { path: 'mail', component: MailView },
      ],
    },
    { path: '/login', component: LoginView },
    { path: '/enroll', component: EnrollView },
    { path: '/compliance', component: ComplianceView },
    { path: '/compliance/reports/:id', component: ReportView, props: true },
    { path: '/compliance/remediations/:id', component: RemediationView, props: true },
    { path: '/compliance/batches/:id', component: BatchView, props: true },
    { path: '/vulnerabilities', component: VulnsView },
    { path: '/vulnerabilities/:id', component: VulnView, props: true },
    { path: '/urgent', component: VulnsView, props: { urgent: true } },
    { path: '/lifecycle', component: LifecycleView },
    { path: '/inventory', component: InventoryView },
    { path: '/inventory/identities', component: IdentitiesView },
    { path: '/inventory/groups', component: GroupsView },
    { path: '/inventory/sources', component: SourcesView },
    { path: '/inventory/scan', component: ScanView },
    { path: '/inventory/software', component: SoftwareView },
    { path: '/inventory/new', component: MachineView },
    { path: '/inventory/:id', component: MachineView, props: true },
    { path: '/:pathMatch(.*)*', component: NotFoundView },
  ],
})
