import { createRoot } from 'react-dom/client';
import App from './App.tsx';
import './index.css';
import { initAntiInspect } from './utils/antiInspect';
import { installContentCopyShield } from './utils/contentShield';

initAntiInspect();
installContentCopyShield();

createRoot(document.getElementById('root')!).render(<App />);
