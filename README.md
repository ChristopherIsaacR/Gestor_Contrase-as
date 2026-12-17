# PassVault

PWA de gestor personal de contraseñas, sin backend y con cifrado local en el navegador.

## Requisitos
- Node.js 20 o superior (solo para pruebas locales opcionales).
- Cuenta de GitHub y Vercel para despliegue.

## Ejecutar localmente
No abras `index.html` con doble clic: Web Crypto, módulos ES y Service Worker requieren un contexto seguro.
Puedes usar un servidor estático local:

```bash
npx serve .
```

Abre la URL que indique `serve`. Para probar la PWA y el Service Worker en local, usa `localhost`.

## Desplegar en Vercel
1. Sube el contenido de esta carpeta a un repositorio GitHub.
2. En Vercel, selecciona **Add New → Project**.
3. Importa el repositorio.
4. Framework Preset: **Other**.
5. Build Command: dejar vacío.
6. Output Directory: `.` (raíz del proyecto).
7. Deploy.

Vercel detectará `vercel.json` y aplicará cabeceras de seguridad. La aplicación es estática: no requiere variables de entorno, base de datos ni Docker.

## Funciones
- AES-256-GCM mediante Web Crypto API.
- PBKDF2-SHA-256 con 600.000 iteraciones.
- IndexedDB para almacenar únicamente datos cifrados.
- Contraseña maestra no persistida.
- Bloqueo automático por inactividad.
- Generador criptográficamente aleatorio.
- Exportación/importación de backups cifrados.
- PWA con caché de recursos estáticos.

## Limitaciones importantes
- **No hay sincronización:** cada navegador/dispositivo tiene una bóveda independiente.
- Si borras los datos del sitio/navegador, perderás la bóveda local. Conserva backups cifrados fuera del dispositivo.
- Si olvidas la contraseña maestra, no se puede recuperar la bóveda sin conocerla.
- La limpieza del portapapeles depende de los permisos y capacidades del navegador.
- Una PWA no es una extensión de autocompletado de contraseñas del navegador.

## Advertencia de seguridad
Este proyecto es una base funcional educativa y no ha sido auditado profesionalmente. No lo uses como único almacén de credenciales críticas hasta realizar pruebas de seguridad independientes. El cifrado local protege los datos almacenados, pero no protege frente a código malicioso servido desde el hosting mientras la aplicación está desbloqueada. Protege la cuenta de Vercel y GitHub con MFA, revisa cambios antes de desplegar y mantén backups cifrados.
