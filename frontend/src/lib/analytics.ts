import { apiFetch } from "./api";

export function getSocDashboard(): Promise<any> {
  return apiFetch<any>("/analytics/soc-dashboard");
}

export function getAnalyticsDashboard() {
  return apiFetch("/analytics/dashboard");
}

export function getAlertAnalytics() {
  return apiFetch("/analytics/alerts");
}

export function getIncidentAnalytics() {
  return apiFetch("/analytics/incidents");
}

export function getDetectionAnalytics() {
  return apiFetch("/analytics/detection");
}

export function getPhishingAnalytics() {
  return apiFetch("/analytics/phishing");
}

export function getVulnerabilityAnalytics() {
  return apiFetch("/analytics/vulnerabilities");
}

export function getRiskDistribution() {
  return apiFetch("/analytics/risk-distribution");
}

export function getAnalyticsTrends(days = 7): Promise<any> {
  return apiFetch<any>(`/analytics/trends?days=${days}`);
}