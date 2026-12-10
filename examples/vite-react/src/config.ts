// Minimal Vite + React configuration example audited by envspec.

export interface AppConfig {
  apiUrl: string;
  appName: string;
  enableAnalytics: boolean;
  isDev: boolean;
}

export const config: AppConfig = {
  apiUrl: import.meta.env.VITE_API_URL,
  appName: import.meta.env.VITE_APP_NAME ?? "envspec-demo",
  enableAnalytics: import.meta.env.VITE_ENABLE_ANALYTICS === "true",
  isDev: import.meta.env.DEV,
};
