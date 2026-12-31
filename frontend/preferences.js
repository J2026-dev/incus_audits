// Local display preferences only. Pass storage explicitly so unavailable or
// denied localStorage never prevents this module from being imported.
export const INSTANCE_SORT_KEYS = Object.freeze([
  "speed", "risk_count", "connections", "src_count", "dst_count", "rx", "tx",
  "rx_rate", "tx_rate", "tcp", "cpu", "memory", "disk",
]);

// Order matches the eight header/cell pairs in app.js instances().
export const INSTANCE_COLUMNS = Object.freeze([
  {key: "identity", label: "容器 / 项目", required: true},
  {key: "resources", label: "CPU / 内存"},
  {key: "disk", label: "系统盘"},
  {key: "speed", label: "实时速率"},
  {key: "connections", label: "连接"},
  {key: "peers", label: "来源 / 去向 IP"},
  {key: "traffic", label: "累计收发"},
  {key: "control", label: "手动处置"},
].map(column => Object.freeze(column)));

const STORAGE_PREFIX = "incus:instance-preferences:v1:";
const MAX_STORED_LENGTH = 4096;
const MAX_INPUT_KEYS = 32;
const MAX_INPUT_COLUMNS = 64;
const columnKeys = INSTANCE_COLUMNS.map(column => column.key);

export function defaultPreferences() {
  return {version: 1, sort: "speed", descending: true, columns: [...columnKeys]};
}

// Read data properties only: caller-supplied getters, prototypes and toJSON
// methods must never become part of validation or serialization.
function ownValue(object, key) {
  const descriptor = Object.getOwnPropertyDescriptor(object, key);
  return descriptor && Object.hasOwn(descriptor, "value") ? descriptor.value : undefined;
}

export function normalizePreferences(value) {
  const result = defaultPreferences();
  try {
    if (!value || typeof value !== "object" || Array.isArray(value)) return result;
    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) return result;
    const keys = Reflect.ownKeys(value);
    if (keys.length > MAX_INPUT_KEYS ||
        keys.some(key => key === "__proto__" || key === "prototype" || key === "constructor") ||
        ownValue(value, "version") !== 1) return result;

    const sort = ownValue(value, "sort");
    const descending = ownValue(value, "descending");
    const columns = ownValue(value, "columns");
    if (INSTANCE_SORT_KEYS.includes(sort)) result.sort = sort;
    if (typeof descending === "boolean") result.descending = descending;
    if (Array.isArray(columns) && columns.length <= MAX_INPUT_COLUMNS) {
      const selected = new Set();
      for (let index = 0; index < columns.length; index++) {
        const key = ownValue(columns, index);
        if (typeof key === "string" && columnKeys.includes(key)) selected.add(key);
      }
      result.columns = INSTANCE_COLUMNS
        .filter(column => column.required || selected.has(column.key))
        .map(column => column.key);
    }
    return result;
  } catch {
    // Proxies and other malformed live inputs may throw during inspection.
    return defaultPreferences();
  }
}

function storageKey(scope) {
  // Match audit/administrators.py username(): trim, lowercase, 1–32 ASCII
  // characters, starting with a letter or digit. No anonymous shared scope.
  if (typeof scope !== "string" || scope.length > 256) return null;
  const username = scope.trim();
  return /^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$/.test(username)
    ? STORAGE_PREFIX + username.toLowerCase() : null;
}

/** Return a fresh canonical preference object; never write during loading. */
export function loadPreferences(storage, scope) {
  try {
    const key = storageKey(scope);
    if (!key) return defaultPreferences();
    const raw = storage.getItem(key);
    if (typeof raw !== "string" || raw.length > MAX_STORED_LENGTH) return defaultPreferences();
    return normalizePreferences(JSON.parse(raw));
  } catch {
    return defaultPreferences();
  }
}

/** Return true only when setItem succeeds, including for sanitized defaults. */
export function savePreferences(storage, scope, value) {
  try {
    const key = storageKey(scope);
    if (!key) return false;
    const preferences = normalizePreferences(value);
    storage.setItem(key, JSON.stringify(preferences));
    return true;
  } catch {
    return false;
  }
}

/** Remove only this administrator's entry; return whether removeItem succeeds. */
export function clearPreferences(storage, scope) {
  try {
    const key = storageKey(scope);
    if (!key) return false;
    storage.removeItem(key);
    return true;
  } catch {
    return false;
  }
}
