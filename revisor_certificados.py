#!/usr/bin/env python3
"""
Revisor de certificados TLS.

Qué hace:
  - Lee certificados guardados en archivos o carpetas (PEM o DER) y avisa si
    han caducado, si caducan pronto o si usan criptografía débil.
  - Si se le pide con --servidor, se conecta a UN servidor (como haría un
    navegador), revisa su certificado y mira qué versiones de TLS acepta.

Qué NO hace:
  - No busca servidores ni recorre redes: solo mira el que tú escribas.
  - No ataca, no descifra tráfico y no modifica nada.

Solo usa la biblioteca estándar de Python 3.
"""

import argparse
import base64
import datetime
import hashlib
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import warnings

UTC = datetime.timezone.utc
EXTENSIONES = (".pem", ".crt", ".cer", ".der")
TAMANO_MAXIMO = 5 * 1024 * 1024  # un certificado ocupa pocos KB: 5 MB sobra
ORDEN_GRAVEDAD = {"alto": 0, "medio": 1, "info": 2}

# Los certificados no guardan nombres como «SHA-256», sino números (OID).
OID_FIRMA = {
    "1.2.840.113549.1.1.4": "RSA con MD5",
    "1.2.840.113549.1.1.5": "RSA con SHA-1",
    "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.113549.1.1.11": "RSA con SHA-256",
    "1.2.840.113549.1.1.12": "RSA con SHA-384",
    "1.2.840.113549.1.1.13": "RSA con SHA-512",
    "1.2.840.10045.4.1": "ECDSA con SHA-1",
    "1.2.840.10045.4.3.2": "ECDSA con SHA-256",
    "1.2.840.10045.4.3.3": "ECDSA con SHA-384",
    "1.2.840.10045.4.3.4": "ECDSA con SHA-512",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}
FIRMAS_DEBILES = {
    "1.2.840.113549.1.1.4", "1.2.840.113549.1.1.5", "1.2.840.10045.4.1",
}
OID_CURVA = {
    "1.2.840.10045.3.1.1": ("P-192", 192),
    "1.3.132.0.33": ("P-224", 224),
    "1.2.840.10045.3.1.7": ("P-256", 256),
    "1.3.132.0.34": ("P-384", 384),
    "1.3.132.0.35": ("P-521", 521),
}
OID_NOMBRE = {"2.5.4.3": "CN", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.6": "C"}
OID_RSA = "1.2.840.113549.1.1.1"
OID_EC = "1.2.840.10045.2.1"
OID_SAN = "2.5.29.17"
OID_RESTRICCIONES = "2.5.29.19"
OID_USO_EXTENDIDO = "2.5.29.37"
OID_USO_SERVIDOR = "1.3.6.1.5.5.7.3.1"
OID_USO_CUALQUIERA = "2.5.29.37.0"


class ErrorCertificado(Exception):
    """El contenido no es un certificado que sepamos leer."""


# --------------------------------------------------------------------------
# 1. Leer DER: el formato binario de los certificados
# --------------------------------------------------------------------------
# Todo en DER son cajas «etiqueta + longitud + contenido», y unas cajas
# pueden llevar otras dentro, como muñecas rusas.

def leer_caja(datos, pos=0):
    """Lee una caja y devuelve (etiqueta, contenido, posición siguiente)."""
    if pos + 2 > len(datos):
        raise ErrorCertificado("datos cortados")
    etiqueta, longitud = datos[pos], datos[pos + 1]
    pos += 2
    if longitud & 0x80:  # longitud larga: este byte dice cuántos bytes ocupa
        cuantos = longitud & 0x7F
        if not 1 <= cuantos <= 4 or pos + cuantos > len(datos):
            raise ErrorCertificado("longitud no válida")
        longitud = int.from_bytes(datos[pos:pos + cuantos], "big")
        pos += cuantos
    if pos + longitud > len(datos):
        raise ErrorCertificado("datos cortados")
    return etiqueta, datos[pos:pos + longitud], pos + longitud


def leer_cajas(datos):
    """Lee todas las cajas que hay seguidas: lista de (etiqueta, contenido)."""
    cajas, pos = [], 0
    while pos < len(datos):
        etiqueta, contenido, pos = leer_caja(datos, pos)
        cajas.append((etiqueta, contenido))
    return cajas


def leer_oid(datos):
    """Convierte un OID binario en texto, por ejemplo «2.5.4.3»."""
    numeros, valor = [], 0
    for byte in datos:
        valor = (valor << 7) | (byte & 0x7F)
        if not byte & 0x80:  # el bit alto a 0 marca el final de cada número
            numeros.append(valor)
            valor = 0
    if not numeros:
        raise ErrorCertificado("OID vacío")
    primero = min(numeros[0] // 40, 2)  # los dos primeros números van juntos
    return ".".join(map(str, [primero, numeros[0] - 40 * primero] + numeros[1:]))


def leer_fecha(etiqueta, datos):
    """Convierte UTCTime (0x17) o GeneralizedTime (0x18) en fecha UTC."""
    texto = datos.decode("ascii")
    if etiqueta == 0x17:  # solo dos cifras de año: 50-99 son 19xx
        texto = ("19" if int(texto[:2]) >= 50 else "20") + texto
    return datetime.datetime.strptime(texto, "%Y%m%d%H%M%SZ").replace(tzinfo=UTC)


def limpiar(texto):
    """Cambia caracteres de control por «?».

    El texto del certificado lo escribe otra persona: sin esto podría enviar
    órdenes a la terminal para borrar o falsear lo que se ve en pantalla.
    """
    return "".join(c if c.isprintable() else "?" for c in texto)


def leer_nombre(datos):
    """Lee un nombre (titular o emisor), por ejemplo «CN=ejemplo.test, O=X»."""
    partes = []
    for _, conjunto in leer_cajas(datos):
        for _, atributo in leer_cajas(conjunto):
            (_, oid), (tipo, valor) = leer_cajas(atributo)[:2]
            siglas = OID_NOMBRE.get(leer_oid(oid))
            if siglas:
                codificacion = "utf-16-be" if tipo == 0x1E else "utf-8"
                texto = valor.decode(codificacion, "replace")
                partes.append(siglas + "=" + limpiar(texto))
    return ", ".join(partes) or "(sin nombre)"


def leer_clave(datos):
    """Devuelve (tipo, bits) de la clave pública. Bits es None si no se sabe."""
    (_, algoritmo), (_, bits_clave) = leer_cajas(datos)[:2]
    partes = leer_cajas(algoritmo)
    oid = leer_oid(partes[0][1])
    if oid == OID_RSA:
        # El primer byte dice cuántos bits sobran; después va (módulo, exponente).
        _, contenido, _ = leer_caja(bits_clave[1:])
        modulo = int.from_bytes(leer_cajas(contenido)[0][1], "big")
        return "RSA", modulo.bit_length()
    if oid == OID_EC and len(partes) > 1 and partes[1][0] == 0x06:
        curva = leer_oid(partes[1][1])
        nombre, bits = OID_CURVA.get(curva, ("curva " + curva, None))
        return "EC " + nombre, bits
    if oid in ("1.3.101.112", "1.3.101.113"):
        return OID_FIRMA[oid], 256 if oid.endswith("112") else 456
    return "tipo " + oid, None


def leer_extensiones(datos, cert):
    """Anota en «cert» los nombres válidos, si es una CA y sus usos."""
    _, lista, _ = leer_caja(datos)
    for _, extension in leer_cajas(lista):
        partes = leer_cajas(extension)
        oid, (_, valor, _) = leer_oid(partes[0][1]), leer_caja(partes[-1][1])
        if oid == OID_SAN:
            for etiqueta, nombre in leer_cajas(valor):
                if etiqueta == 0x82:  # nombre DNS
                    cert["nombres"].append(limpiar(nombre.decode("ascii", "replace")))
                elif etiqueta == 0x87:  # dirección IP
                    cert["nombres"].append(str(ipaddress.ip_address(nombre)))
        elif oid == OID_RESTRICCIONES:
            cert["es_ca"] = any(e == 0x01 and v != b"\0" for e, v in leer_cajas(valor))
        elif oid == OID_USO_EXTENDIDO:
            cert["usos"] = [leer_oid(v) for _, v in leer_cajas(valor)]


def leer_certificado(der):
    """Convierte un certificado DER en un diccionario con lo que nos interesa."""
    try:
        etiqueta, contenido, _ = leer_caja(der)
        if etiqueta != 0x30:
            raise ErrorCertificado("no es un certificado")
        principal, algoritmo = leer_cajas(contenido)[:2]
        campos = leer_cajas(principal[1])
        if campos[0][0] == 0xA0:  # la versión es opcional; no la necesitamos
            campos = campos[1:]
        # Orden fijo: nº de serie, firma, emisor, validez, titular, clave...
        emisor, validez, titular, clave = (c[1] for c in campos[2:6])
        desde, hasta = leer_cajas(validez)[:2]
        tipo_clave, bits = leer_clave(clave)
        oid_firma = leer_oid(leer_cajas(algoritmo[1])[0][1])
        cert = {
            "titular": leer_nombre(titular),
            "emisor": leer_nombre(emisor),
            "autofirmado": titular == emisor,
            "desde": leer_fecha(*desde),
            "hasta": leer_fecha(*hasta),
            "clave": tipo_clave,
            "bits": bits,
            "oid_firma": oid_firma,
            "firma": OID_FIRMA.get(oid_firma, "OID " + oid_firma),
            "nombres": [],
            "es_ca": False,
            "usos": [],
            "huella": hashlib.sha256(der).hexdigest(),
        }
        for etiqueta, valor in campos[6:]:
            if etiqueta == 0xA3:
                leer_extensiones(valor, cert)
        return cert
    except (ValueError, IndexError, TypeError) as error:
        raise ErrorCertificado("certificado dañado o no reconocido") from error


# --------------------------------------------------------------------------
# 2. Decidir si el certificado está bien
# --------------------------------------------------------------------------

def nombre_coincide(patron, servidor):
    """¿Vale este nombre del certificado para el servidor?

    «*.ejemplo.test» vale para «www.ejemplo.test», pero no para
    «ejemplo.test» ni para «a.b.ejemplo.test»: el * cubre un solo nivel.
    """
    try:
        return ipaddress.ip_address(patron) == ipaddress.ip_address(servidor)
    except ValueError:
        pass  # alguno no es una IP: se comparan como nombres
    patron, servidor = patron.lower().rstrip("."), servidor.lower().rstrip(".")
    if patron.startswith("*."):
        primero, punto, resto = servidor.partition(".")
        return bool(primero and punto) and "." in resto and resto == patron[2:]
    return patron == servidor


def limite_validez(desde):
    """Días máximos que las CA públicas pueden dar, según la fecha de emisión."""
    # Reglas del CA/Browser Forum; cada vez son más cortos.
    for inicio, dias in (((2029, 3, 15), 47), ((2027, 3, 15), 100),
                         ((2026, 3, 15), 200), ((2020, 9, 1), 398)):
        if desde >= datetime.datetime(*inicio, tzinfo=UTC):
            return dias
    return 825


def revisar(cert, ahora, dias_aviso=30, servidor=None):
    """Devuelve la lista de avisos: tuplas (gravedad, mensaje)."""
    avisos = []
    # Un certificado raíz es de una CA y no lleva nombres de servidor.
    es_raiz = cert["autofirmado"] and cert["es_ca"] and not cert["nombres"]
    para_servidor = not cert["usos"] or bool(
        {OID_USO_SERVIDOR, OID_USO_CUALQUIERA} & set(cert["usos"]))

    restante = cert["hasta"] - ahora
    if restante < datetime.timedelta(0):
        avisos.append(("alto", f"Caducado hace {(-restante).days} días: renuévalo"))
    elif restante <= datetime.timedelta(days=dias_aviso):
        avisos.append(("medio", f"Caduca pronto, en {restante.days} días: prepara la renovación"))
    if cert["desde"] > ahora:
        avisos.append(("alto", "Todavía no es válido: revisa la fecha de inicio y el reloj del equipo"))

    minimo = 2048 if cert["clave"] == "RSA" else 224
    if cert["bits"] is None:
        avisos.append(("info", f"Clave no reconocida ({cert['clave']}): revísala a mano"))
    elif cert["bits"] < minimo:
        avisos.append(("alto", f"Clave débil: {cert['clave']} de {cert['bits']} bits (mínimo {minimo})"))

    # En una raíz la firma no se usa: se confía en ella por estar en la lista.
    if cert["oid_firma"] in FIRMAS_DEBILES and not es_raiz:
        avisos.append(("alto", f"Firma débil ({cert['firma']}): usa SHA-256 o superior"))

    if es_raiz:
        avisos.append(("info", "Es un certificado raíz (de una autoridad, no de un servidor)"))
    elif cert["autofirmado"]:
        avisos.append(("medio", "Autofirmado: vale para pruebas, pero nadie externo confirma de quién es"))

    if not cert["es_ca"] and para_servidor:
        if not cert["nombres"]:
            avisos.append(("medio", "Sin nombres alternativos (SAN): los navegadores lo rechazan"))
        duracion = (cert["hasta"] - cert["desde"]).days
        limite = limite_validez(cert["desde"])
        if not cert["autofirmado"] and duracion > limite:
            avisos.append(("info", f"Dura {duracion} días; las CA públicas no pueden pasar de {limite} "
                                   "(en una CA privada puede ser normal)"))

    if servidor and not any(nombre_coincide(n, servidor) for n in cert["nombres"]):
        avisos.append(("alto", f"El certificado no es para «{limpiar(servidor)}»"))
    return sorted(avisos, key=lambda aviso: ORDEN_GRAVEDAD[aviso[0]])


# --------------------------------------------------------------------------
# 3. Certificados en archivos
# --------------------------------------------------------------------------

PATRON_PEM = re.compile(
    rb"-----BEGIN (?:TRUSTED |X509 )?CERTIFICATE-----(.*?)-----END", re.DOTALL)
PATRON_PRIVADA = re.compile(rb"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----")


def extraer_certificados(contenido):
    """Saca los certificados (en DER) del contenido de un archivo PEM o DER."""
    if b"-----BEGIN" not in contenido:
        return [contenido] if contenido[:1] == b"\x30" else []
    try:
        return [base64.b64decode(b"".join(bloque.split()), validate=True)
                for bloque in PATRON_PEM.findall(contenido)]
    except ValueError as error:
        raise ErrorCertificado("base64 dañado") from error


def buscar_archivos(rutas):
    """Convierte archivos y carpetas en una lista de archivos."""
    archivos = []
    for ruta in rutas:
        if os.path.isdir(ruta):
            for carpeta, subcarpetas, nombres in os.walk(ruta):
                subcarpetas.sort()
                archivos += [os.path.join(carpeta, n) for n in sorted(nombres)
                             if n.lower().endswith(EXTENSIONES)]
        else:
            archivos.append(ruta)
    return archivos


def revisar_archivos(rutas, ahora, dias_aviso):
    """Revisa los archivos. Devuelve (resultados, errores)."""
    resultados, errores, vistos = [], [], set()
    for archivo in buscar_archivos(rutas):
        try:
            # isfile evita quedarse esperando en tuberías u otros especiales.
            if not os.path.isfile(archivo):
                raise ErrorCertificado("no existe o no es un archivo normal")
            if os.path.getsize(archivo) > TAMANO_MAXIMO:
                raise ErrorCertificado("demasiado grande para ser un certificado")
            with open(archivo, "rb") as f:
                contenido = f.read()
            certificados = extraer_certificados(contenido)
            con_clave = bool(PATRON_PRIVADA.search(contenido))
            if not certificados and not con_clave:
                raise ErrorCertificado("no contiene certificados")
            if con_clave:
                resultados.append({
                    "origen": archivo, "certificado": None,
                    "avisos": [("info", "Contiene una clave privada: no la compartas ni "
                                        "la subas a Git, y limita quién puede leerla")]})
            for numero, der in enumerate(certificados, 1):
                cert = leer_certificado(der)
                if cert["huella"] in vistos:  # el mismo certificado repetido
                    continue
                vistos.add(cert["huella"])
                origen = archivo + (f" (nº {numero})" if len(certificados) > 1 else "")
                resultados.append({"origen": origen, "certificado": cert,
                                   "avisos": revisar(cert, ahora, dias_aviso)})
        except (OSError, ErrorCertificado) as error:
            motivo = getattr(error, "strerror", None) or str(error)
            errores.append(f"{limpiar(archivo)}: {motivo}")
    return resultados, errores


# --------------------------------------------------------------------------
# 4. Certificado de un servidor
# --------------------------------------------------------------------------

VERSIONES = [
    ("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1),
    ("TLS 1.2", ssl.TLSVersion.TLSv1_2), ("TLS 1.3", ssl.TLSVersion.TLSv1_3),
]


def separar_servidor(texto):
    """Acepta «host», «host:puerto», «[ipv6]:puerto» o una dirección https://."""
    texto = re.sub(r"^https://", "", texto.strip(), flags=re.IGNORECASE)
    texto = re.split(r"[/?#]", texto, maxsplit=1)[0]
    puerto = "443"
    if texto.startswith("["):
        host, _, resto = texto[1:].partition("]")
        if resto:
            if not resto.startswith(":"):
                raise ValueError("dirección no válida")
            puerto = resto[1:]
    elif texto.count(":") == 1:
        host, puerto = texto.split(":")
    else:
        host = texto  # sin puerto, o una IPv6 sin corchetes
    if not re.fullmatch(r"[0-9]{1,5}", puerto) or not 1 <= int(puerto) <= 65535:
        raise ValueError("el puerto debe ser un número entre 1 y 65535")
    if not host or re.search(r"[\s@,*]", host):
        raise ValueError("escribe un solo servidor, por ejemplo ejemplo.com:443")
    if ":" not in host:
        host = host.encode("idna").decode("ascii")  # nombres con ñ o acentos
    return host, int(puerto)


def conectar(host, puerto, contexto, espera):
    """Hace la negociación TLS. Devuelve (certificado DER, versión usada)."""
    with socket.create_connection((host, puerto), timeout=espera) as conexion:
        with contexto.wrap_socket(conexion, server_hostname=host) as tls:
            return tls.getpeercert(binary_form=True), tls.version()


def contexto_sin_verificar():
    """Contexto que acepta cualquier certificado.

    Solo sirve para MIRAR certificados malos (caducados, autofirmados...).
    No se envía ningún dato. No lo copies en un programa normal: quitaría
    la protección que da TLS.
    """
    contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    contexto.check_hostname = False
    contexto.verify_mode = ssl.CERT_NONE
    return contexto


def probar_version(host, puerto, version, espera):
    """¿Acepta el servidor esta versión? True, False o None (no se sabe)."""
    contexto = contexto_sin_verificar()
    try:
        with warnings.catch_warnings():
            # Python avisa de que TLS 1.0 y 1.1 son viejos: justo lo que buscamos.
            warnings.simplefilter("ignore", DeprecationWarning)
            # Sin SECLEVEL=0, OpenSSL se niega a usar versiones antiguas.
            contexto.set_ciphers("DEFAULT:@SECLEVEL=0")
            contexto.minimum_version = version
            contexto.maximum_version = version
    except (ValueError, ssl.SSLError):
        return None  # la biblioteca de este equipo no la tiene
    try:
        conectar(host, puerto, contexto, espera)
        return True
    except ssl.SSLError as error:
        if error.reason in ("NO_PROTOCOLS_AVAILABLE", "NO_CIPHERS_AVAILABLE"):
            return None  # el fallo es de este equipo, no del servidor
        return False
    except ConnectionResetError:
        return False  # algunos servidores cortan en vez de responder
    except OSError:
        return None


def comprobar_confianza(host, puerto, espera, archivo_ca=None):
    """Comprueba la cadena de confianza. Devuelve None si es buena, o el motivo."""
    contexto = ssl.create_default_context(cafile=archivo_ca)
    contexto.check_hostname = False  # el nombre lo revisa la función revisar()
    try:
        conectar(host, puerto, contexto, espera)
        return None
    except ssl.SSLCertVerificationError as error:
        return error.verify_message or "certificado no válido"


def revisar_servidor(host, puerto, ahora, dias_aviso, espera=5, archivo_ca=None):
    """Revisa el certificado y las versiones de TLS de un servidor."""
    contexto = contexto_sin_verificar()
    contexto.set_ciphers("DEFAULT:@SECLEVEL=0")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        contexto.minimum_version = ssl.TLSVersion.TLSv1
    der, version_usada = conectar(host, puerto, contexto, espera)
    cert = leer_certificado(der)
    avisos = revisar(cert, ahora, dias_aviso, servidor=host)

    try:
        motivo = comprobar_confianza(host, puerto, espera, archivo_ca)
        if motivo:
            avisos.append(("alto", "Este equipo no confía en el certificado: " + limpiar(motivo)))
    except OSError as error:
        motivo = "no se pudo comprobar"
        avisos.append(("info", f"No se pudo comprobar la confianza: {limpiar(str(error))}"))

    versiones = {nombre: probar_version(host, puerto, version, espera)
                 for nombre, version in VERSIONES}
    for nombre in ("TLS 1.0", "TLS 1.1"):
        if versiones[nombre]:
            avisos.append(("medio", f"Acepta {nombre}, obsoleto desde 2021: desactívalo"))
    if versiones["TLS 1.3"] is False:
        avisos.append(("info", "No acepta TLS 1.3, la versión más moderna"))
    if versiones["TLS 1.2"] is False and versiones["TLS 1.3"] is False:
        avisos.append(("alto", "No acepta ninguna versión segura de TLS (1.2 o 1.3)"))

    avisos.sort(key=lambda aviso: ORDEN_GRAVEDAD[aviso[0]])
    origen = f"[{host}]:{puerto}" if ":" in host else f"{host}:{puerto}"
    return {"origen": origen, "certificado": cert, "avisos": avisos,
            "tls": {"version_usada": version_usada, "versiones": versiones,
                    "confianza": "correcta" if motivo is None else motivo}}


# --------------------------------------------------------------------------
# 5. Mostrar el resultado
# --------------------------------------------------------------------------

def mostrar(resultado, ahora):
    """Escribe en pantalla el informe de un certificado."""
    print("== " + limpiar(resultado["origen"]))
    cert = resultado["certificado"]
    if cert:
        nombres = ", ".join(cert["nombres"][:5]) or "(ninguno)"
        if len(cert["nombres"]) > 5:
            nombres += f" y {len(cert['nombres']) - 5} más"
        dias = (cert["hasta"] - ahora).days
        plazo = f"quedan {dias} días" if cert["hasta"] >= ahora else "CADUCADO"
        # Los tipos EC ya llevan el tamaño en el nombre (P-256).
        bits = f" de {cert['bits']} bits" if cert["clave"] == "RSA" else ""
        print(f"  Titular:  {cert['titular']}")
        print(f"  Emisor:   {cert['emisor']}")
        print(f"  Nombres:  {nombres}")
        print(f"  Validez:  {cert['desde']:%Y-%m-%d} a {cert['hasta']:%Y-%m-%d} ({plazo})")
        print(f"  Clave:    {cert['clave']}{bits}")
        print(f"  Firma:    {cert['firma']}")
    if "tls" in resultado:
        palabras = {True: "sí", False: "no", None: "no se sabe"}
        tls = resultado["tls"]
        print("  Acepta:   " + ", ".join(
            f"{nombre} {palabras[valor]}" for nombre, valor in tls["versiones"].items()))
        print(f"  Confianza: {limpiar(tls['confianza'])}")
    for gravedad, mensaje in resultado["avisos"]:
        print(f"  [{gravedad}] {mensaje}")
    if not resultado["avisos"]:
        print("  [bien] Sin avisos")
    print()


def a_json(resultados, errores):
    """Convierte los resultados a texto JSON (las fechas, en formato ISO)."""
    lista = [dict(r, avisos=[{"gravedad": g, "mensaje": m} for g, m in r["avisos"]])
             for r in resultados]
    return json.dumps({"resultados": lista, "errores": errores}, ensure_ascii=False,
                      indent=2, default=lambda fecha: fecha.isoformat())


def dias_positivos(texto):
    """Valida --dias: un número entero de 0 en adelante."""
    numero = int(texto)
    if not 0 <= numero <= 36500:
        raise argparse.ArgumentTypeError("debe estar entre 0 y 36500")
    return numero


def crear_parser():
    parser = argparse.ArgumentParser(
        description="Revisa certificados TLS: caducidad, claves débiles, nombres y versiones.",
        epilog="Códigos de salida: 0 sin problemas, 1 hay avisos altos o medios, 2 error.")
    parser.add_argument("rutas", nargs="*", help="archivos o carpetas con certificados")
    parser.add_argument("--servidor", metavar="HOST[:PUERTO]",
                        help="revisa un servidor tuyo (puerto 443 si no se indica)")
    parser.add_argument("--ca", metavar="ARCHIVO",
                        help="con --servidor: autoridad (PEM) en la que confiar, en vez de las del sistema")
    parser.add_argument("--dias", type=dias_positivos, default=30, metavar="N",
                        help="avisa si caduca en N días o menos (por defecto, 30)")
    parser.add_argument("--solo-problemas", action="store_true",
                        help="muestra solo lo que tenga avisos altos o medios")
    parser.add_argument("--json", action="store_true", help="salida en JSON")
    return parser


def tiene_problemas(resultado):
    return any(gravedad != "info" for gravedad, _ in resultado["avisos"])


def main(argumentos=None):
    parser = crear_parser()
    opciones = parser.parse_args(argumentos)
    if not opciones.rutas and not opciones.servidor:
        parser.error("indica un archivo, una carpeta o --servidor")
    if opciones.ca and not opciones.servidor:
        parser.error("--ca solo se usa con --servidor")

    ahora = datetime.datetime.now(UTC)
    resultados, errores = revisar_archivos(opciones.rutas, ahora, opciones.dias)
    if opciones.servidor:
        try:
            host, puerto = separar_servidor(opciones.servidor)
            resultados.append(revisar_servidor(
                host, puerto, ahora, opciones.dias, archivo_ca=opciones.ca))
        except (OSError, ValueError, ErrorCertificado) as error:
            errores.append(f"{limpiar(opciones.servidor)}: {limpiar(str(error))}")
    if not resultados and not errores:
        errores.append("no se encontraron certificados (" + ", ".join(EXTENSIONES) + ")")

    con_problemas = sum(map(tiene_problemas, resultados))
    visibles = [r for r in resultados if tiene_problemas(r) or not opciones.solo_problemas]
    if opciones.json:
        print(a_json(visibles, errores))
    else:
        for resultado in visibles:
            mostrar(resultado, ahora)
        total = sum(1 for r in resultados if r["certificado"])
        print(f"Certificados revisados: {total}. Con problemas: {con_problemas}.")
    for error in errores:
        print("Error: " + error, file=sys.stderr)
    if errores:
        return 2
    return 1 if con_problemas else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit("\nInterrumpido.")
    except BrokenPipeError:  # por ejemplo, al usar «| head»
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(2)
