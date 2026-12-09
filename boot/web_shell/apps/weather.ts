/**
 * HR-OS Weather & Climate Station Application
 * ============================================
 * Provides multi-city atmospheric telemetry, real-time sensor polling,
 * interactive temperature gauges, and multi-day climate forecasting.
 * Connected to HR-OS VFS configuration storage and network stack.
 */

import { AppDefinition, AppId, StartMenuSlot, WINDOW_CLOSE_HOOKS, WindowManagerInterface, WindowState, escapeHtml } from "../core/types";
import { hasLiveKernelGateway, markKernelGatewayUnavailable } from "../core/surface";
import { SVG_ICONS } from "../ui/icons";
import { AUDIO_ENGINE } from "../core/audio";

export interface AqiCategoryInfo {
  readonly label:
    | "Good"
    | "Moderate"
    | "Unhealthy for Sensitive Groups"
    | "Unhealthy"
    | "Very Unhealthy"
    | "Hazardous";
  readonly color: string;
}

export function classifyAqi(rawAqi: number): AqiCategoryInfo {
  const aqi = Number.isFinite(rawAqi) ? Math.max(0, rawAqi) : 0;
  if (aqi <= 50) return { label: "Good", color: "#10b981" };
  if (aqi <= 100) return { label: "Moderate", color: "#ca8a04" };
  if (aqi <= 150) return { label: "Unhealthy for Sensitive Groups", color: "#ea580c" };
  if (aqi <= 200) return { label: "Unhealthy", color: "#dc2626" };
  if (aqi <= 300) return { label: "Very Unhealthy", color: "#7e22ce" };
  return { label: "Hazardous", color: "#881337" };
}

// Strongly-typed constants
const WEATHER_APP_ID = AppId.Weather;
const WEATHER_APP_TITLE = "Weather";
const WEATHER_CONFIG_PATH = "/etc/weather.conf";
const SENSOR_PORT = "Open-Meteo Satellite";

const SATELLITE_SIGNAL_SVG = `<svg xmlns="http://www.w3.org/2000/svg" width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="#15803d" stroke-width="1.5" stroke-linecap="round" style="display:inline-block;vertical-align:middle;margin-right:4px;"><circle cx="4" cy="12" r="1.5" fill="#15803d"/><path d="M4 8a4 4 0 0 1 4 4"/><path d="M4 4.5a7.5 7.5 0 0 1 7.5 7.5"/><path d="M4 1a11 11 0 0 1 11 11"/></svg>`;

const WEATHER_SVGS = {
  sun: `<svg xmlns="http://www.w3.org/2000/svg" width="100%" height="100%" viewBox="0 0 24 24" fill="none"><path d="M 7 12 a 5 5 0 1 0 10 0 a 5 5 0 1 0 -10 0 Z" fill="#f59e0b"/><path d="M12 1v2M12 21v2M4.22 4.22l1.42 1.42M18.36 18.36l1.42 1.42M1 12h2M21 12h2M4.22 19.78l1.42-1.42M18.36 5.64l1.42-1.42" stroke="#f59e0b" stroke-width="2" stroke-linecap="round"/></svg>`,
  partlyCloudy: `<svg xmlns="http://www.w3.org/2000/svg" width="100%" height="100%" viewBox="0 0 24 24" fill="none"><path d="M 4 8 a 4 4 0 1 0 8 0 a 4 4 0 1 0 -8 0 Z" fill="#f59e0b"/><path d="M6 18h12a4 4 0 0 0 0-8 6 6 0 0 0-11.6-1.6A4 4 0 0 0 6 18z" fill="#cbd5e1" stroke="#94a3b8" stroke-width="1.5"/></svg>`,
  cloudy: `<svg xmlns="http://www.w3.org/2000/svg" width="100%" height="100%" viewBox="0 0 24 24" fill="none"><path d="M6 18h12a4 4 0 0 0 0-8 6 6 0 0 0-11.6-1.6A4 4 0 0 0 6 18z" fill="#94a3b8" stroke="#64748b" stroke-width="1.5"/></svg>`,
  rain: `<svg xmlns="http://www.w3.org/2000/svg" width="100%" height="100%" viewBox="0 0 24 24" fill="none"><path d="M6 15h12a4 4 0 0 0 0-8 6 6 0 0 0-11.6-1.6A4 4 0 0 0 6 15z" fill="#94a3b8"/><path d="M 8 17 L 6 21" stroke="#38bdf8" stroke-width="2" stroke-linecap="round"/><path d="M 12 17 L 10 21" stroke="#38bdf8" stroke-width="2" stroke-linecap="round"/><path d="M 16 17 L 14 21" stroke="#38bdf8" stroke-width="2" stroke-linecap="round"/></svg>`,
  fog: `<svg xmlns="http://www.w3.org/2000/svg" width="100%" height="100%" viewBox="0 0 24 24" fill="none" stroke="#94a3b8" stroke-width="2" stroke-linecap="round"><path d="M 4 8 L 20 8"/><path d="M 2 12 L 22 12"/><path d="M 5 16 L 19 16"/><path d="M 7 20 L 17 20"/></svg>`,
};

function getWeatherSvg(cond: string): string {
  switch (cond) {
    case "sun": return WEATHER_SVGS.sun;
    case "partly_cloudy": return WEATHER_SVGS.partlyCloudy;
    case "cloudy": return WEATHER_SVGS.cloudy;
    case "rain": return WEATHER_SVGS.rain;
    case "fog": return WEATHER_SVGS.fog;
    default: return WEATHER_SVGS.sun;
  }
}

interface ForecastDay {
  day: string;
  cond: string;
  high: number;
  low: number;
}

interface CityWeather {
  name: string;
  country: string;
  tempC: number;
  tempF: number;
  condition: string;
  iconCode: string;
  humidity: number;
  pressure: number;
  windSpeed: string;
  uvIndex: string;
  aqi: number;
  highC: number;
  lowC: number;
  forecast: ForecastDay[];
}

const WEATHER_DATA: CityWeather[] = [
  {
    name: "Athens",
    country: "GR",
    tempC: 28,
    tempF: 82,
    condition: "Sunny / Clear",
    iconCode: "sun",
    humidity: 42,
    pressure: 1015,
    windSpeed: "14 km/h NW",
    uvIndex: "7 (High)",
    aqi: 28,
    highC: 31,
    lowC: 19,
    forecast: [
      { day: "Mon", cond: "sun", high: 29, low: 20 },
      { day: "Tue", cond: "sun", high: 31, low: 21 },
      { day: "Wed", cond: "partly_cloudy", high: 30, low: 20 },
      { day: "Thu", cond: "partly_cloudy", high: 28, low: 19 },
      { day: "Fri", cond: "sun", high: 29, low: 20 },
    ],
  },
  {
    name: "Tokyo",
    country: "JP",
    tempC: 24,
    tempF: 75,
    condition: "Partly Cloudy",
    iconCode: "partly_cloudy",
    humidity: 68,
    pressure: 1009,
    windSpeed: "18 km/h E",
    uvIndex: "5 (Moderate)",
    aqi: 32,
    highC: 26,
    lowC: 18,
    forecast: [
      { day: "Mon", cond: "partly_cloudy", high: 25, low: 19 },
      { day: "Tue", cond: "rain", high: 23, low: 18 },
      { day: "Wed", cond: "rain", high: 22, low: 17 },
      { day: "Thu", cond: "partly_cloudy", high: 24, low: 18 },
      { day: "Fri", cond: "sun", high: 26, low: 19 },
    ],
  },
  {
    name: "New York",
    country: "US",
    tempC: 21,
    tempF: 70,
    condition: "Clear & Breezy",
    iconCode: "cloudy",
    humidity: 55,
    pressure: 1021,
    windSpeed: "12 km/h NE",
    uvIndex: "6 (Moderate)",
    aqi: 45,
    highC: 23,
    lowC: 15,
    forecast: [
      { day: "Mon", cond: "cloudy", high: 23, low: 16 },
      { day: "Tue", cond: "sun", high: 25, low: 17 },
      { day: "Wed", cond: "rain", high: 20, low: 14 },
      { day: "Thu", cond: "partly_cloudy", high: 22, low: 15 },
      { day: "Fri", cond: "sun", high: 24, low: 16 },
    ],
  },
  {
    name: "London",
    country: "UK",
    tempC: 17,
    tempF: 63,
    condition: "Light Showers",
    iconCode: "rain",
    humidity: 78,
    pressure: 1003,
    windSpeed: "22 km/h SW",
    uvIndex: "3 (Low)",
    aqi: 22,
    highC: 19,
    lowC: 12,
    forecast: [
      { day: "Mon", cond: "rain", high: 16, low: 12 },
      { day: "Tue", cond: "rain", high: 18, low: 13 },
      { day: "Wed", cond: "partly_cloudy", high: 19, low: 14 },
      { day: "Thu", cond: "rain", high: 17, low: 12 },
      { day: "Fri", cond: "partly_cloudy", high: 18, low: 13 },
    ],
  },
  {
    name: "Paris",
    country: "FR",
    tempC: 19,
    tempF: 66,
    condition: "Scattered Clouds",
    iconCode: "cloudy",
    humidity: 65,
    pressure: 1012,
    windSpeed: "15 km/h W",
    uvIndex: "4 (Moderate)",
    aqi: 38,
    highC: 21,
    lowC: 13,
    forecast: [
      { day: "Mon", cond: "cloudy", high: 21, low: 14 },
      { day: "Tue", cond: "sun", high: 22, low: 15 },
      { day: "Wed", cond: "partly_cloudy", high: 20, low: 13 },
      { day: "Thu", cond: "rain", high: 18, low: 12 },
      { day: "Fri", cond: "sun", high: 22, low: 14 },
    ],
  },
  {
    name: "San Francisco",
    country: "US",
    tempC: 18,
    tempF: 64,
    condition: "Mild & Coastal Fog",
    iconCode: "fog",
    humidity: 72,
    pressure: 1016,
    windSpeed: "24 km/h W",
    uvIndex: "5 (Moderate)",
    aqi: 18,
    highC: 20,
    lowC: 12,
    forecast: [
      { day: "Mon", cond: "fog", high: 19, low: 13 },
      { day: "Tue", cond: "partly_cloudy", high: 20, low: 13 },
      { day: "Wed", cond: "sun", high: 21, low: 14 },
      { day: "Thu", cond: "fog", high: 18, low: 12 },
      { day: "Fri", cond: "partly_cloudy", high: 19, low: 13 },
    ],
  },
];

export const WeatherApp: AppDefinition = {
  id: WEATHER_APP_ID,
  name: "Weather Station",
  subtitle: "Climate & Atmosphere",
  category: "Utilities",
  binaryPath: "/bin/weather.elf",
  iconSvg: SVG_ICONS.xpWeather || SVG_ICONS.weather,
  iconBg: "#0284c7",
  iconGlow: "#888888",
  defaultWidth: 490,
  defaultHeight: 410,
  startMenuSlot: StartMenuSlot.FrequentLeft,
  startMenuLabel: "Weather Radar",
  desktopShortcut: false,
  desktopShortcutLabel: "Weather",
  cliAliases: ["weather", "weather.elf"],
  hotkeys: ["F9", "f9", "9", "Digit9", "Numpad9"],
  launch: (wm: WindowManagerInterface) => {
    let selectedCityIdx = 0;
    let isFahrenheit = false;
    let lastUpdated = new Date().toLocaleTimeString();

    // Load saved preferences from ExFAT / VFS
    const loadConfig = () => {
      try {
        const hostSdk = window.hrOs;
        if (hostSdk && hostSdk.fs && typeof hostSdk.fs.readFile === "function") {
          const cfg = hostSdk.fs.readFile(WEATHER_CONFIG_PATH);
          if (cfg) {
            const parsed = JSON.parse(cfg);
            if (typeof parsed.cityIdx === "number" && parsed.cityIdx >= 0 && parsed.cityIdx < WEATHER_DATA.length) {
              selectedCityIdx = parsed.cityIdx;
            }
              if (typeof parsed.isFahrenheit === "boolean") {
              isFahrenheit = parsed.isFahrenheit;
            }
          }
        }
      } catch (err) {
        console.debug("[WeatherApp] Using default weather settings:", err);
      }
    };

    const saveConfig = () => {
      try {
        const hostSdk = window.hrOs;
        if (hostSdk && hostSdk.fs && typeof hostSdk.fs.writeFile === "function") {
          const cfg = JSON.stringify({ cityIdx: selectedCityIdx, isFahrenheit });
          hostSdk.fs.writeFile(WEATHER_CONFIG_PATH, cfg);
        }
      } catch (err) {
        console.warn("[WeatherApp] Failed to save config:", err);
      }
    };

    loadConfig();

    wm.openWindow({
      id: WEATHER_APP_ID,
      title: WEATHER_APP_TITLE,
      iconSvg: SVG_ICONS.xpTabWeather || SVG_ICONS.weather,
      iconBg: "#0284c7",
      width: 490,
      height: 436,
      x: 160,
      y: 52,
      contentRenderer: (body: HTMLElement, winState: WindowState) => {
        body.style.background = '#ece9d8';
        body.style.backgroundColor = '#ece9d8';
        body.style.boxSizing = 'border-box';
        body.style.width = '100%';
        body.style.height = '100%';
        body.style.border = '1px solid #7f9db9';
        body.style.borderRadius = '0';
        body.style.boxShadow = 'none';

        let requestGeneration = 0;
        const fetchLiveWeather = (idx: number) => {
          const c = WEATHER_DATA[idx];
          if (!c || typeof fetch !== 'function' || !hasLiveKernelGateway()) return;
          const reqGen = ++requestGeneration;
          const locOrigin =
            typeof window !== 'undefined' &&
            typeof window.location?.origin === 'string' &&
            window.location.origin.startsWith('http://')
              ? window.location.origin
              : 'http://10.0.2.2:18080';
          const url = `${locOrigin}/api/weather?city=${encodeURIComponent(c.name)}`;
          fetch(url)
            .then(res => {
              if (!res.ok) {
                if (res.status === 404 || res.status === 405) {
                  markKernelGatewayUnavailable();
                }
                return null;
              }
              return res.json();
            })
            .then((data: Partial<CityWeather> | null) => {
              if (reqGen !== requestGeneration || idx !== selectedCityIdx) {
                return;
              }
              if (data && typeof data.tempC === 'number') {
                WEATHER_DATA[idx] = {
                  ...c,
                  tempC: data.tempC,
                  tempF: typeof data.tempF === 'number' ? data.tempF : (data.tempC * 9) / 5 + 32,
                  condition: data.condition || c.condition,
                  iconCode: data.iconCode || c.iconCode,
                  humidity: data.humidity ?? c.humidity,
                  pressure: data.pressure ?? c.pressure,
                  windSpeed: data.windSpeed || c.windSpeed,
                  uvIndex: data.uvIndex || c.uvIndex,
                  aqi: data.aqi ?? c.aqi,
                  highC: data.highC ?? c.highC,
                  lowC: data.lowC ?? c.lowC,
                  forecast: Array.isArray(data.forecast) && data.forecast.length > 0 ? data.forecast : c.forecast,
                };
                lastUpdated = new Date().toLocaleTimeString();
                renderView();
              }
            })
            .catch(err => {
              markKernelGatewayUnavailable();
              console.debug('[WeatherApp] Live weather fetch fallback:', err);
            });
        };

        const fmtTemp = (val: number): string => val.toFixed(1);

        const renderView = () => {
          const city = WEATHER_DATA[selectedCityIdx];
          const displayTemp = fmtTemp(isFahrenheit ? city.tempF : city.tempC);
          const unitSymbol = isFahrenheit ? "°F" : "°C";
          const highTemp = fmtTemp(isFahrenheit ? (city.highC * 9) / 5 + 32 : city.highC);
          const lowTemp = fmtTemp(isFahrenheit ? (city.lowC * 9) / 5 + 32 : city.lowC);
          const rangeCold = isFahrenheit ? "32.0°F" : "0.0°C";
          const rangeComfort = isFahrenheit ? "68.0°F" : "20.0°C";
          const rangeHot = isFahrenheit ? "104.0°F" : "40.0°C";

          // Temperature bar percentage (clamped 0°C to 40°C)
          const pct = Math.max(0, Math.min(100, Math.round((city.tempC / 40) * 100)));

          body.innerHTML = `
            <div class="weather-container weather-app-container" style="display:flex;flex-direction:column;height:100%;background-color:#ece9d8;border:1px solid #7f9db9;border-radius: 0;box-shadow: none;box-sizing:border-box;position:relative;color:#111827;font-family:DejaVu Sans,sans-serif;font-size:11px;user-select:none;">
              
              <!-- Menu / Status Bar -->
              <div style="background-color:#ece9d8;border:1px solid #ece9d8;border-bottom:1px solid #d1cbba;box-sizing:border-box;padding:3px 8px;display:flex;justify-content:space-between;align-items:center;font-size:11px;">
                <div style="display:flex;gap:6px;align-items:center;">
                  <span style="font-weight:bold;color:#003399;">Source:</span>
                  <span style="color:#15803d;display:inline-flex;align-items:center;">${SATELLITE_SIGNAL_SVG}<span>${SENSOR_PORT}</span></span>
                </div>
                <div style="display:flex;gap:4px;align-items:center;">
                  <input id="wx-city-input" type="text" placeholder="City name..." style="width:90px;height:18px;border:1px solid #7f9db9;padding:0 4px;font-size:10px;background:#ffffff;color:#111827;" />
                  <button id="wx-city-search-btn" style="background-color:#ffffff;border:1px solid #7f9db9;padding:1px 6px;border-radius: 0;font-size:10px;cursor:pointer;color:#003399;font-weight:bold;">Find</button>
                  <button id="wx-toggle-unit" style="background-color:#ffffff;border:1px solid #7f9db9;padding:1px 6px;border-radius: 0;font-size:10px;cursor:pointer;font-weight:bold;color:#003399;">
                    Unit: ${unitSymbol}
                  </button>
                  <button id="wx-refresh-btn" style="background-color:#ffffff;border:1px solid #7f9db9;padding:1px 6px;border-radius: 0;font-size:10px;cursor:pointer;color:#111827;">
                    Refresh
                  </button>
                </div>
              </div>

              <!-- City Selector Tabs -->
              <div style="display:flex;background-color:#d8d4c8;padding:4px 6px 0 6px;gap:2px;border-bottom:1px solid #7f9db9;">
                ${WEATHER_DATA.map((c, idx) => `
                  <div class="wx-tab ${idx === selectedCityIdx ? "active" : ""}" data-idx="${idx}" style="
                    padding:3px 8px;
                    border:1px solid ${idx === selectedCityIdx ? "#7f9db9" : "#a8a498"};
                    border-bottom:${idx === selectedCityIdx ? "1px solid #ece9d8" : "none"};
                    background-color:${idx === selectedCityIdx ? "#ece9d8" : "#d0ccc0"};
                    font-weight:${idx === selectedCityIdx ? "bold" : "normal"};
                    color:${idx === selectedCityIdx ? "#003399" : "#333333"};
                    border-top-left-radius: 0;
                    border-top-right-radius: 0;
                    cursor:pointer;
                    font-size:11px;
                    margin-bottom:${idx === selectedCityIdx ? "-1px" : "0"};
                  ">
                    ${escapeHtml(c.name)}
                  </div>
                `).join("")}
              </div>

              <!-- Main Content Area -->
              <div style="padding:8px 10px;flex:1;display:flex;flex-direction:column;gap:6px;overflow-y:auto;background-color:#ece9d8;box-sizing:border-box;">
                
                <!-- Big Temperature Display Card -->
                <div style="background-color:#ffffff;border:1px inset #7f9db9;box-sizing:border-box;border-radius: 0;padding:8px 14px;display:flex;align-items:center;justify-content:space-between;box-shadow: none;">
                  <div>
                    <div style="font-size:17px;font-weight:bold;color:#003399;">${escapeHtml(city.name)}, ${escapeHtml(city.country)}</div>
                    <div style="font-size:11.5px;color:#555555;margin-top:2px;font-variant-numeric:tabular-nums;">${escapeHtml(city.condition)} &#8226; High: ${highTemp}${unitSymbol} / Low: ${lowTemp}${unitSymbol}</div>
                    <div style="font-size:10px;color:#64748b;margin-top:4px;font-variant-numeric:tabular-nums;">Updated: ${escapeHtml(lastUpdated)}</div>
                  </div>
                  <div style="display:flex;align-items:center;gap:12px;">
                    <div style="width:36px;height:36px;display:flex;align-items:center;justify-content:center;">${getWeatherSvg(city.iconCode)}</div>
                    <div style="font-size:34px;font-weight:bold;color:#003399;font-family:DejaVu Sans,sans-serif;font-variant-numeric:tabular-nums;min-width:118px;text-align:right;">${displayTemp}${unitSymbol}</div>
                  </div>
                </div>

                <!-- Temperature Range Bar -->
                <div style="background-color:#ffffff;border:1px inset #7f9db9;box-sizing:border-box;padding:6px 10px;border-radius: 0;">
                  <div style="display:flex;justify-content:space-between;font-size:10px;color:#666666;margin-bottom:3px;font-variant-numeric:tabular-nums;">
                    <span>Cold (${rangeCold})</span>
                    <span>Comfort (${rangeComfort})</span>
                    <span>Hot (${rangeHot})</span>
                  </div>
                  <div style="height:10px;background-color:#e5e7eb;border-radius: 0;border:1px solid #9ca3af;box-sizing:border-box;">
                    <div style="height:8px;width:${pct}%;background-color:#3b82f6;border:1px solid #1d4ed8;border-radius: 0;box-sizing:border-box;"></div>
                  </div>
                </div>

                <!-- Atmospheric Telemetry Grid -->
                <div style="display:flex;flex-wrap:wrap;gap:6px;font-variant-numeric:tabular-nums;">
                  <div style="width:calc(33.33% - 4px);box-sizing:border-box;background-color:#ffffff;border:1px inset #7f9db9;padding:6px 8px;border-radius: 0;">
                    <div style="color:#666666;font-size:10px;">Relative Humidity</div>
                    <div style="font-size:13px;font-weight:bold;color:#003399;margin-top:2px;font-variant-numeric:tabular-nums;">${Number(city.humidity) || 0}%</div>
                  </div>
                  <div style="width:calc(33.33% - 4px);box-sizing:border-box;background-color:#ffffff;border:1px inset #7f9db9;padding:6px 8px;border-radius: 0;">
                    <div style="color:#666666;font-size:10px;">Barometric Pressure</div>
                    <div style="font-size:13px;font-weight:bold;color:#003399;margin-top:2px;font-variant-numeric:tabular-nums;">${Number(city.pressure) || 0} hPa</div>
                  </div>
                  <div style="width:calc(33.33% - 4px);box-sizing:border-box;background-color:#ffffff;border:1px inset #7f9db9;padding:6px 8px;border-radius: 0;">
                    <div style="color:#666666;font-size:10px;">Wind Speed</div>
                    <div style="font-size:13px;font-weight:bold;color:#003399;margin-top:2px;font-variant-numeric:tabular-nums;">${escapeHtml(city.windSpeed)}</div>
                  </div>
                  <div style="width:calc(33.33% - 4px);box-sizing:border-box;background-color:#ffffff;border:1px inset #7f9db9;padding:6px 8px;border-radius: 0;">
                    <div style="color:#666666;font-size:10px;">UV Index</div>
                    <div style="font-size:13px;font-weight:bold;color:#003399;margin-top:2px;font-variant-numeric:tabular-nums;">${escapeHtml(city.uvIndex)}</div>
                  </div>
                  <div style="width:calc(33.33% - 4px);box-sizing:border-box;background-color:#ffffff;border:1px inset #7f9db9;padding:6px 8px;border-radius: 0;">
                    <div style="color:#666666;font-size:10px;">Air Quality Index</div>
                    ${(() => {
                      const aqiNum = Number.isFinite(city.aqi) ? Math.max(0, Math.round(city.aqi)) : 0;
                      const aqiInfo = classifyAqi(aqiNum);
                      return `<div id="wx-aqi-value" style="font-size:13px;font-weight:bold;color:${aqiInfo.color};margin-top:2px;font-variant-numeric:tabular-nums;">${aqiNum} (${escapeHtml(aqiInfo.label)})</div>`;
                    })()}
                  </div>
                  <div style="width:calc(33.33% - 4px);box-sizing:border-box;background-color:#ffffff;border:1px inset #7f9db9;padding:6px 8px;border-radius: 0;">
                    <div style="color:#666666;font-size:10px;">Daily High / Low</div>
                    <div style="font-size:13px;font-weight:bold;color:#003399;margin-top:2px;font-variant-numeric:tabular-nums;">${highTemp}${unitSymbol} / ${lowTemp}${unitSymbol}</div>
                  </div>
                </div>

                <!-- 5-Day Forecast Strip -->
                <div style="background-color:#ffffff;border:1px inset #7f9db9;box-sizing:border-box;border-radius: 0;padding:8px 10px;">
                  <div style="font-weight:bold;color:#003399;margin-bottom:6px;font-size:11px;">5-Day Weather Forecast</div>
                  <div style="display:flex;justify-content:space-between;gap:4px;font-variant-numeric:tabular-nums;">
                    ${city.forecast.map((f) => {
                      const fHigh = fmtTemp(isFahrenheit ? (f.high * 9) / 5 + 32 : f.high);
                      const fLow = fmtTemp(isFahrenheit ? (f.low * 9) / 5 + 32 : f.low);
                      return `
                        <div style="flex:1;text-align:center;background-color:#f8f9fa;border:1px solid #e5e7eb;border-radius: 0;padding:4px 2px;">
                          <div style="font-weight:bold;color:#333333;font-size:10px;">${escapeHtml(f.day)}</div>
                          <div style="width:20px;height:20px;margin:2px auto;display:flex;align-items:center;justify-content:center;">${getWeatherSvg(f.cond)}</div>
                          <div style="font-size:10.5px;font-weight:bold;color:#003399;font-variant-numeric:tabular-nums;">${fHigh}°</div>
                          <div style="font-size:9.5px;color:#64748b;font-variant-numeric:tabular-nums;">${fLow}°</div>
                        </div>
                      `;
                    }).join("")}
                  </div>
                </div>

              </div>
            </div>
          `;

          // Tab click events
          body.querySelectorAll(".wx-tab").forEach((tab) => {
            (tab as HTMLElement).onclick = () => {
              const idxStr = tab.getAttribute("data-idx");
              if (idxStr !== null) {
                selectedCityIdx = parseInt(idxStr, 10);
                saveConfig();
                renderView();
                fetchLiveWeather(selectedCityIdx);
              }
            };
          });

          // Toggle unit button
          const unitBtn = body.querySelector("#wx-toggle-unit") as HTMLElement;
          if (unitBtn) {
            unitBtn.onclick = () => {
              isFahrenheit = !isFahrenheit;
              saveConfig();
              renderView();
            };
          }

          // Refresh button
          const refreshBtn = body.querySelector("#wx-refresh-btn") as HTMLElement;
          if (refreshBtn) {
            refreshBtn.onclick = () => {
              AUDIO_ENGINE.playClick();
              lastUpdated = new Date().toLocaleTimeString();
              const hostSdk = window.hrOs;
              if (hostSdk && hostSdk.ui) {
                hostSdk.ui.notify("Weather Station", `Polling atmospheric telemetry for ${city.name}...`, "info");
              }
              fetchLiveWeather(selectedCityIdx);
              renderView();
            };
          }

          // City search input + Find button
          const cityInput = body.querySelector("#wx-city-input") as HTMLInputElement | null;
          const citySearchBtn = body.querySelector("#wx-city-search-btn") as HTMLElement | null;
          const executeCitySearch = () => {
            if (!cityInput) return;
            const query = cityInput.value.trim();
            if (!query) return;
            const existingIdx = WEATHER_DATA.findIndex(c => c.name.toLowerCase() === query.toLowerCase());
            if (existingIdx >= 0) {
              selectedCityIdx = existingIdx;
              saveConfig();
              renderView();
              fetchLiveWeather(selectedCityIdx);
              return;
            }
            const newIdx = WEATHER_DATA.length;
            WEATHER_DATA.push({
              name: query,
              country: "GL",
              tempC: 20,
              tempF: 68,
              condition: "Fetching...",
              iconCode: "partly_cloudy",
              humidity: 50,
              pressure: 1013,
              windSpeed: "10 km/h",
              uvIndex: "4 (Moderate)",
              aqi: 25,
              highC: 22,
              lowC: 14,
              forecast: WEATHER_DATA[0].forecast,
            });
            selectedCityIdx = newIdx;
            saveConfig();
            renderView();
            fetchLiveWeather(selectedCityIdx);
          };
          if (citySearchBtn) citySearchBtn.onclick = executeCitySearch;
          if (cityInput) {
            cityInput.onkeydown = (e: KeyboardEvent) => {
              if (e.key === "Enter") executeCitySearch();
            };
          }
        };

        renderView();
        fetchLiveWeather(selectedCityIdx);
        if (winState?.element) {
          WINDOW_CLOSE_HOOKS.set(winState.element, () => {
            requestGeneration++;
          });
        }
      },
    });
  },
};

