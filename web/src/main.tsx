import React from 'react';
import ReactDOM from 'react-dom/client';
import { AdminApp } from './admin/AdminApp';
import { App } from './App';
import { UwuLabels } from '@uwusuite/design';
import { useLanguage } from './lib/i18n';
import { applyAppearance } from './lib/settings';
import { load } from './lib/web/core';
import './styles/index.css';

// Dark by default, like the other UwU apps; the settings switch to light or follow the system.
applyAppearance();
// The crypto starts loading right away, while the page draws.
void load();

const root = document.getElementById('root');
if (!root) throw new Error('#root missing from index.html');

// One app, two places: the vault at `/`, the admin portal at `/admin`.
const admin = location.pathname.replace(/\/+$/, '') === '/admin';

/** The design components' own words (upload, close …) in the app's language. */
function Root() {
  return <UwuLabels labels={useLanguage()}>{admin ? <AdminApp /> : <App />}</UwuLabels>;
}

ReactDOM.createRoot(root).render(
  <React.StrictMode>
    <Root />
  </React.StrictMode>,
);
