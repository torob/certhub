// Minimal React types. The repository does not depend on @types/react; these
// declarations cover the React API that the UI uses.
declare module "react" {
  export type ReactNode = unknown;
  export type Dispatch<T> = (value: T) => void;
  export type SetStateAction<T> = T | ((previous: T) => T);
  export type RefObject<T> = { current: T };
  export type Context<T> = { Provider: any; Consumer: any; _default?: T };
  export const Fragment: unknown;
  export function createElement(type: unknown, props?: Record<string, unknown> | null, ...children: ReactNode[]): unknown;
  export function createContext<T>(defaultValue: T): Context<T>;
  export function useContext<T>(context: Context<T>): T;
  export function useEffect(effect: () => void | (() => void), deps?: unknown[]): void;
  export function useLayoutEffect(effect: () => void | (() => void), deps?: unknown[]): void;
  export function useMemo<T>(factory: () => T, deps: unknown[]): T;
  export function useCallback<T extends (...args: any[]) => any>(callback: T, deps: unknown[]): T;
  export function useRef<T>(initial: T): RefObject<T>;
  export function useId(): string;
  export function useState<T>(initial: T | (() => T)): [T, (value: SetStateAction<T>) => void];
}

declare module "react/jsx-runtime" {
  export const Fragment: unknown;
  export function jsx(type: unknown, props: unknown, key?: unknown): unknown;
  export function jsxs(type: unknown, props: unknown, key?: unknown): unknown;
  export namespace JSX {
    type Element = any;
    interface ElementClass {}
    interface ElementAttributesProperty {}
    interface ElementChildrenAttribute {
      children: {};
    }
    interface IntrinsicAttributes {
      key?: string | number | null;
    }
    interface IntrinsicElements {
      [name: string]: any;
    }
  }
}

declare module "react-dom/client" {
  export interface Root {
    render(element: unknown): void;
    unmount(): void;
  }
  export function createRoot(container: Element | DocumentFragment): Root;
}
