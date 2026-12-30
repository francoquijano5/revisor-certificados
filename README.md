# Revisor de certificados TLS

Herramienta en Python que revisa **certificados TLS** (los que hay detrás del candado de `https://`) y avisa si han caducado, si caducan pronto o si usan criptografía débil. Puede leerlos de tus archivos o preguntárselo a un servidor tuyo.

Un certificado es como el DNI de una web: dice de quién es, quién lo ha expedido y hasta cuándo vale. Si caduca, los navegadores muestran un aviso de peligro y muchos programas dejan de conectarse.

## Qué hace
- Revisa archivos y carpetas con certificados PEM o DER (`.pem`, `.crt`, `.cer`, `.der`), **sin usar la red**.
- Avisa de:
  - certificados caducados, a punto de caducar o que todavía no son válidos;
  - claves débiles (RSA de menos de 2048 bits, curvas de menos de 224) y firmas con MD5 o SHA-1;
  - certificados autofirmados o sin nombres alternativos (SAN);
  - archivos que contienen una clave privada (no la muestra).
- Con `--servidor` se conecta a **un** servidor y además comprueba:
  - si el nombre coincide y si tu equipo confía en el certificado;
  - qué versiones acepta: TLS 1.0 y 1.1 (obsoletas), 1.2 y 1.3.

## Qué NO hace
- No busca servidores ni recorre redes: solo mira el que tú escribas.
- No explota fallos, no descifra tráfico y no cambia nada.
- No comprueba si el certificado ha sido **revocado** (CRL u OCSP).
- No revisa los cifrados uno a uno ni fallos concretos como Heartbleed.

## Requisitos
- Python 3.8 o superior. Solo usa la biblioteca estándar.
- `openssl` en la terminal, solo para las pruebas y para crear los certificados de ejemplo.
- No necesita permisos de administrador.

Probado en Ubuntu con Python 3.14; no se ha probado en otras versiones ni sistemas.

## Instalación
```bash
git clone https://github.com/francoquijano5/revisor-certificados.git
cd revisor-certificados
python3 revisor_certificados.py --help
```

## Uso paso a paso

### 1. Crear un certificado malo para practicar
Es ficticio: clave de solo 1024 bits y 10 días de vida.
```bash
openssl req -x509 -newkey rsa:1024 -nodes -days 10 -subj "/CN=ejemplo.test" -addext "subjectAltName=DNS:ejemplo.test" -keyout prueba.key -out prueba.pem
```

### 2. Revisarlo
```bash
python3 revisor_certificados.py prueba.pem
```
Salida real:
```
== prueba.pem
  Titular:  CN=ejemplo.test
  Emisor:   CN=ejemplo.test
  Nombres:  ejemplo.test
  Validez:  2026-12-30 a 2027-01-09 (quedan 9 días)
  Clave:    RSA de 1024 bits
  Firma:    RSA con SHA-256
  [alto] Clave débil: RSA de 1024 bits (mínimo 2048)
  [medio] Caduca pronto, en 9 días: prepara la renovación
  [medio] Autofirmado: vale para pruebas, pero nadie externo confirma de quién es

Certificados revisados: 1. Con problemas: 1.
```

### 3. Revisar una carpeta entera
En Ubuntu puedes probar con las autoridades en las que confía tu equipo:
```bash
python3 revisor_certificados.py --solo-problemas /etc/ssl/certs
```

### 4. Revisar un servidor de prueba en tu equipo
Crea un certificado para `localhost`:
```bash
openssl req -x509 -newkey rsa:2048 -nodes -days 90 -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost" -keyout local.key -out local.pem
```
Arranca el servidor en una terminal (se para con Ctrl+C):
```bash
openssl s_server -accept 127.0.0.1:8443 -cert local.pem -key local.key -quiet
```
Revísalo desde otra:
```bash
python3 revisor_certificados.py --servidor localhost:8443
```
Salida real:
```
== localhost:8443
  Titular:  CN=localhost
  Emisor:   CN=localhost
  Nombres:  localhost
  Validez:  2026-12-30 a 2027-03-30 (quedan 89 días)
  Clave:    RSA de 2048 bits
  Firma:    RSA con SHA-256
  Acepta:   TLS 1.0 no, TLS 1.1 no, TLS 1.2 sí, TLS 1.3 sí
  Confianza: self-signed certificate
  [alto] Este equipo no confía en el certificado: self-signed certificate
  [medio] Autofirmado: vale para pruebas, pero nadie externo confirma de quién es

Certificados revisados: 1. Con problemas: 1.
```
Los errores que escriba `openssl s_server` son normales: son las versiones antiguas que rechaza.

Para confiar en ese certificado solo durante la revisión, añade `--ca local.pem`.

### 5. Otras opciones
```bash
python3 revisor_certificados.py --dias 60 prueba.pem   # avisa con más antelación
python3 revisor_certificados.py --json prueba.pem      # salida en JSON
```

## Cómo interpretar el resultado

| Gravedad | Qué significa |
|---|---|
| `alto` | Hay que arreglarlo: caducado, clave o firma débil, nombre equivocado o sin confianza |
| `medio` | Conviene actuar: caduca pronto, autofirmado, sin SAN o acepta TLS 1.0/1.1 |
| `info` | Dato para saber; no cuenta como problema |

- **Autofirmado:** normal en pruebas o en un router casero. En una web pública, no.
- **«no se sabe» en una versión de TLS:** tu equipo no pudo probarla o hubo un fallo de red. No significa que el servidor la rechace.
- **Raíz con SHA-1:** no se marca. En una raíz se confía por estar en la lista del sistema, no por su firma.

Códigos de salida, útiles para automatizar: `0` sin problemas, `1` hay avisos altos o medios, `2` error.

## Cómo funciona por dentro
1. Un archivo PEM es el certificado binario (DER) escrito en base64. Se decodifica.
2. DER son cajas «etiqueta + longitud + contenido», unas dentro de otras. El programa las abre hasta llegar a las fechas, la clave y los nombres.
3. Cada dato se compara con una regla y genera un aviso si no la cumple.
4. Con `--servidor` hace hasta seis conexiones: leer el certificado, comprobar la confianza y probar cuatro versiones de TLS. Para leer certificados malos desactiva la verificación **solo en esas conexiones** y no envía datos. No copies esa parte en un programa normal.

## Ejecutar las pruebas
```bash
python3 -m unittest -v
```
Son 29. Crean certificados ficticios en una carpeta temporal y servidores que solo escuchan en `127.0.0.1`. Sin `openssl` se saltan las que lo necesitan.

## Límites
- De un servidor solo se revisa a fondo su propio certificado, no los intermedios. De la cadena solo se dice si tu equipo confía en ella.
- Comprueba la confianza con las reglas de Python, que desde la versión 3.13 son más estrictas que las de algunos navegadores.
- No sirve para servicios que empiezan sin cifrar y pasan a TLS después (STARTTLS, como el correo en el puerto 587).
- No abre archivos `.p12` o `.pfx`.
- «Sin avisos» no significa que la web sea segura, solo que su certificado pasa estas comprobaciones.

## Uso responsable
Herramienta para aprender y para revisar **tus propios** certificados y servidores, o aquellos para los que tengas permiso. No subas claves privadas a Git: el `.gitignore` incluido las excluye.
