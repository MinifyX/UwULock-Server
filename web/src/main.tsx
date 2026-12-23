import { loadNyuPoses, UwuLabels } from '@uwusuite/design';
import React from 'react';
import ReactDOM from 'react-dom/client';
import { AdminApp } from './admin/AdminApp';
import { App } from './App';
import { useLanguage } from './lib/i18n';
import { applyAppearance } from './lib/settings';
import { load } from './lib/web/core';
import './styles/index.css';

// Dark by default, like the other UwU apps; the settings switch to light or follow the system.
applyAppearance();
// Nyu's painted poses are private (MinifyX/Nyu): the official build serves them under /nyu/
// (CI, nyu-assets). A build without them simply shows no Nyu.
void loadNyuPoses('/nyu/', { app: 'schloss' });
// The crypto starts loading right away, while the page draws.
void load();

const root = document.getElementById('root');
if (!root) throw new Error('#root missing from index.html');

// One app, two places: the vault at `/`, the admin portal at `/admin`.
const admin = location.pathname.replace(/\/+$/, '') === '/admin';

/** The package's own words (the password eye, menus, toasts) in the page's language. */
function Root() {
  return <UwuLabels labels={useLanguage()}>{admin ? <AdminApp /> : <App />}</UwuLabels>;
}

ReactDOM.createRoot(root).render(
  <React.StrictMode>
    <Root />
  </React.StrictMode>,
);
