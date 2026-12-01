import { createContext, useContext } from "react";
import type { Notify } from "../lib/data";

export type Navigate = (path: string, replace?: boolean) => void;

// App-wide actions that shared components need: notifications and in-app
// navigation.
export type AppActions = {
  notify: Notify;
  navigate: Navigate;
};

export const AppContext = createContext<AppActions>({
  notify: () => undefined,
  navigate: (path: string) => window.location.assign(path)
});

export function useApp() {
  return useContext(AppContext);
}
