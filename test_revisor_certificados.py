"""Pruebas del revisor de certificados.

Los certificados son FICTICIOS: se crean con openssl en una carpeta temporal,
con nombres del dominio reservado «.test», y se borran al terminar. Los
servidores de prueba solo escuchan en 127.0.0.1.
"""

import contextlib
import datetime
import io
import json
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
import warnings

import revisor_certificados as rc

UTC = datetime.timezone.utc


def openssl(*argumentos):
    subprocess.run(("openssl",) + argumentos, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def ejecutar(*argumentos):
    """Ejecuta la herramienta y devuelve (código, salida, errores)."""
    salida, errores = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(salida), contextlib.redirect_stderr(errores):
        try:
            codigo = rc.main(list(argumentos))
        except SystemExit as fin:  # argparse termina así
            codigo = fin.code
    return codigo, salida.getvalue(), errores.getvalue()


class ServidorTLS:
    """Servidor TLS mínimo en 127.0.0.1, en un puerto libre."""

    def __init__(self, cert, clave, minima=None, maxima=None):
        self.contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.contexto.set_ciphers("DEFAULT:@SECLEVEL=0")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            self.contexto.minimum_version = minima or ssl.TLSVersion.TLSv1_2
            if maxima:
                self.contexto.maximum_version = maxima
        self.contexto.load_cert_chain(cert, clave)

    def __enter__(self):
        self.escucha = socket.create_server(("127.0.0.1", 0))
        self.escucha.settimeout(0.1)
        self.activo = True
        self.hilo = threading.Thread(target=self.atender)
        self.hilo.start()
        return self.escucha.getsockname()[1]

    def atender(self):
        while self.activo:
            try:
                conexion, _ = self.escucha.accept()
            except socket.timeout:
                continue
            conexion.settimeout(2)
            with conexion, contextlib.suppress(OSError):
                with self.contexto.wrap_socket(conexion, server_side=True) as tls:
                    tls.recv(1)  # espera a que el cliente cierre

    def __exit__(self, *_):
        self.activo = False
        self.hilo.join()
        self.escucha.close()


class PruebasSinCertificados(unittest.TestCase):
    def test_nombre_exacto_y_mayusculas(self):
        self.assertTrue(rc.nombre_coincide("Web.Ejemplo.test", "web.ejemplo.TEST"))
        self.assertFalse(rc.nombre_coincide("ejemplo.test", "otro.test"))

    def test_comodin_cubre_un_solo_nivel(self):
        self.assertTrue(rc.nombre_coincide("*.ejemplo.test", "www.ejemplo.test"))
        for malo in ("ejemplo.test", "a.b.ejemplo.test", ".ejemplo.test"):
            self.assertFalse(rc.nombre_coincide("*.ejemplo.test", malo), malo)
        self.assertFalse(rc.nombre_coincide("*.test", "ejemplo.test"))

    def test_ip(self):
        self.assertTrue(rc.nombre_coincide("::1", "0:0:0:0:0:0:0:1"))
        self.assertFalse(rc.nombre_coincide("127.0.0.1", "127.0.0.2"))

    def test_separar_servidor(self):
        casos = {
            "ejemplo.test": ("ejemplo.test", 443),
            "ejemplo.test:8443": ("ejemplo.test", 8443),
            "https://ejemplo.test/ruta?x=1:2": ("ejemplo.test", 443),
            "[::1]:8443": ("::1", 8443),
            "::1": ("::1", 443),
            "españa.test": ("xn--espaa-rta.test", 443),
        }
        for texto, esperado in casos.items():
            self.assertEqual(rc.separar_servidor(texto), esperado, texto)

    def test_servidor_no_valido(self):
        for texto in ("", "a.test:0", "a.test:99999", "a.test:x", "a.test,b.test",
                      "u@a.test", "[::1]8443", "10.0.0.*"):
            with self.assertRaises(ValueError, msg=texto):
                rc.separar_servidor(texto)

    def test_fechas_de_dos_y_cuatro_cifras(self):
        self.assertEqual(rc.leer_fecha(0x17, b"491231235959Z").year, 2049)
        self.assertEqual(rc.leer_fecha(0x17, b"500101000000Z").year, 1950)
        self.assertEqual(rc.leer_fecha(0x18, b"20500101000000Z").year, 2050)

    def test_oid(self):
        self.assertEqual(rc.leer_oid(bytes.fromhex("2a864886f70d01010b")),
                         "1.2.840.113549.1.1.11")

    def test_datos_danados(self):
        for datos in (b"", b"\x30", b"\x30\x05\x01", b"\x30\x00", b"\x30\x80\x00",
                      b"\x30\x84\xff\xff\xff\xff", b"hola"):
            with self.assertRaises(rc.ErrorCertificado, msg=datos):
                rc.leer_certificado(datos)

    def test_limpia_caracteres_de_control(self):
        self.assertEqual(rc.limpiar("a\x1b[2J\nb"), "a?[2J?b")

    def test_limite_de_validez_segun_emision(self):
        for fecha, dias in (((2026, 3, 14), 398), ((2026, 3, 15), 200),
                            ((2027, 3, 15), 100), ((2029, 3, 15), 47)):
            self.assertEqual(rc.limite_validez(datetime.datetime(*fecha, tzinfo=UTC)), dias)


@unittest.skipUnless(shutil.which("openssl"), "hace falta openssl para crear certificados")
class PruebasConCertificados(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporal = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temporal.cleanup)
        cls.autofirmar("bueno", "-newkey", "rsa:2048")
        cls.autofirmar("debil", "-newkey", "rsa:1024")
        cls.autofirmar("sha1", "-newkey", "rsa:2048", "-sha1")
        cls.autofirmar("ec", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256")
        cls.autofirmar("ca", "-newkey", "rsa:2048", "-addext",
                       "keyUsage=critical,keyCertSign,cRLSign", san=None)
        # Certificados firmados por la CA de prueba, como los de verdad.
        cls.firmar("web", "subjectAltName=DNS:localhost,DNS:*.ejemplo.test,IP:127.0.0.1", 90)
        cls.firmar("sin_san", "basicConstraints=CA:FALSE", 90)
        cls.firmar("largo", "subjectAltName=DNS:ejemplo.test", 900)
        cls.firmar("cliente", "extendedKeyUsage=clientAuth", 90)

    @classmethod
    def ruta(cls, nombre):
        return os.path.join(cls.temporal.name, nombre)

    @classmethod
    def autofirmar(cls, nombre, *extra, san="DNS:ejemplo.test"):
        opciones = ("-addext", "subjectAltName=" + san) if san else ()
        openssl("req", "-x509", "-nodes", "-days", "90", "-subj",
                f"/O=Prueba ficticia/CN={nombre}.test", "-keyout", cls.ruta(nombre + ".key"),
                "-out", cls.ruta(nombre + ".pem"), *extra, *opciones)

    @classmethod
    def firmar(cls, nombre, extension, dias):
        with open(cls.ruta("ext.cnf"), "w", encoding="ascii") as f:
            f.write(extension + "\n")
        openssl("req", "-new", "-nodes", "-newkey", "rsa:2048", "-subj", f"/CN={nombre}.test",
                "-keyout", cls.ruta(nombre + ".key"), "-out", cls.ruta(nombre + ".csr"))
        openssl("x509", "-req", "-in", cls.ruta(nombre + ".csr"), "-CA", cls.ruta("ca.pem"),
                "-CAkey", cls.ruta("ca.key"), "-CAcreateserial", "-days", str(dias),
                "-extfile", cls.ruta("ext.cnf"), "-out", cls.ruta(nombre + ".pem"))

    def cargar(self, nombre):
        with open(self.ruta(nombre + ".pem"), "rb") as f:
            return rc.leer_certificado(rc.extraer_certificados(f.read())[0])

    def avisos(self, nombre, dias=0, **opciones):
        """Avisos del certificado simulando que han pasado «dias» días."""
        ahora = datetime.datetime.now(UTC) + datetime.timedelta(days=dias)
        return rc.revisar(self.cargar(nombre), ahora, **opciones)

    def assertAviso(self, avisos, gravedad, texto):
        self.assertTrue(any(g == gravedad and texto in m for g, m in avisos), avisos)

    # --- Lectura ---
    def test_lee_los_campos(self):
        cert = self.cargar("web")
        self.assertEqual(cert["titular"], "CN=web.test")
        self.assertEqual(cert["emisor"], "O=Prueba ficticia, CN=ca.test")
        self.assertEqual(cert["nombres"], ["localhost", "*.ejemplo.test", "127.0.0.1"])
        self.assertEqual((cert["clave"], cert["bits"]), ("RSA", 2048))
        self.assertEqual(cert["firma"], "RSA con SHA-256")
        self.assertFalse(cert["autofirmado"] or cert["es_ca"])
        self.assertEqual((cert["hasta"] - cert["desde"]).days, 90)

    def test_curva_eliptica(self):
        self.assertEqual(self.cargar("ec")["clave"], "EC P-256")

    def test_huella_igual_que_openssl(self):
        salida = subprocess.run(
            ["openssl", "x509", "-in", self.ruta("web.pem"), "-noout", "-fingerprint", "-sha256"],
            check=True, capture_output=True, text=True).stdout
        self.assertEqual(self.cargar("web")["huella"],
                         salida.strip().split("=")[1].replace(":", "").lower())

    def test_certificado_cortado_no_rompe(self):
        with open(self.ruta("web.pem"), "rb") as f:
            der = rc.extraer_certificados(f.read())[0]
        for final in range(0, len(der), 7):
            with self.assertRaises(rc.ErrorCertificado):
                rc.leer_certificado(der[:final])

    # --- Revisión ---
    def test_correcto_sin_avisos(self):
        self.assertEqual(self.avisos("web", servidor="www.ejemplo.test"), [])

    def test_caducidad(self):
        self.assertAviso(self.avisos("web", dias=75), "medio", "Caduca pronto")
        self.assertAviso(self.avisos("web", dias=100), "alto", "Caducado")
        self.assertAviso(self.avisos("web", dias=-5), "alto", "Todavía no es válido")
        self.assertEqual(self.avisos("web", dias=75, dias_aviso=5), [])

    def test_criptografia_debil(self):
        self.assertAviso(self.avisos("debil"), "alto", "Clave débil")
        self.assertAviso(self.avisos("sha1"), "alto", "Firma débil")

    def test_autofirmado_y_raiz(self):
        self.assertAviso(self.avisos("bueno"), "medio", "Autofirmado")
        self.assertEqual([g for g, _ in self.avisos("ca")], ["info"])

    def test_nombres(self):
        self.assertAviso(self.avisos("web", servidor="otro.test"), "alto", "no es para")
        self.assertAviso(self.avisos("sin_san"), "medio", "SAN")
        self.assertEqual(self.avisos("cliente"), [])

    def test_duracion_larga(self):
        self.assertAviso(self.avisos("largo"), "info", "Dura 900 días")

    # --- Línea de comandos con archivos ---
    def test_codigos_de_salida(self):
        self.assertEqual(ejecutar(self.ruta("web.pem"))[0], 0)
        self.assertEqual(ejecutar(self.ruta("debil.pem"))[0], 1)
        self.assertEqual(ejecutar(self.ruta("no-existe.pem"))[0], 2)
        self.assertEqual(ejecutar()[0], 2)
        self.assertEqual(ejecutar("--dias", "-1", self.ruta("web.pem"))[0], 2)

    def test_carpeta_cadena_y_repetidos(self):
        with tempfile.TemporaryDirectory() as carpeta:
            with open(os.path.join(carpeta, "cadena.pem"), "wb") as cadena:
                for nombre in ("web", "ca", "web"):
                    with open(self.ruta(nombre + ".pem"), "rb") as f:
                        cadena.write(f.read())
            openssl("x509", "-in", self.ruta("ec.pem"), "-outform", "DER",
                    "-out", os.path.join(carpeta, "ec.der"))
            codigo, salida, _ = ejecutar(carpeta)
            self.assertIn("Certificados revisados: 3. Con problemas: 1.", salida)
            self.assertEqual(codigo, 1)
            solo = ejecutar("--solo-problemas", carpeta)[1]
            self.assertIn("ec.der", solo)
            self.assertNotIn("cadena.pem", solo)

    def test_carpeta_vacia(self):
        with tempfile.TemporaryDirectory() as carpeta:
            codigo, _, errores = ejecutar(carpeta)
        self.assertEqual(codigo, 2)
        self.assertIn("no se encontraron", errores)

    def test_avisa_de_clave_privada_sin_mostrarla(self):
        with open(self.ruta("web.key"), "r", encoding="ascii") as f:
            secreto = f.read().splitlines()[3]
        codigo, salida, _ = ejecutar(self.ruta("web.key"))
        self.assertEqual(codigo, 0)
        self.assertIn("Contiene una clave privada", salida)
        self.assertNotIn(secreto, salida)

    def test_json(self):
        datos = json.loads(ejecutar("--json", self.ruta("debil.pem"))[1])
        self.assertEqual(datos["resultados"][0]["certificado"]["bits"], 1024)
        self.assertEqual(datos["resultados"][0]["avisos"][0]["gravedad"], "alto")

    # --- Servidores locales de prueba ---
    def test_servidor_correcto(self):
        with ServidorTLS(self.ruta("web.pem"), self.ruta("web.key")) as puerto:
            codigo, salida, errores = ejecutar(
                "--servidor", f"127.0.0.1:{puerto}", "--ca", self.ruta("ca.pem"))
        self.assertEqual((codigo, errores), (0, ""), salida)
        self.assertIn("TLS 1.2 sí, TLS 1.3 sí", salida)
        self.assertIn("Confianza: correcta", salida)

    def test_servidor_sin_confianza_y_con_otro_nombre(self):
        with ServidorTLS(self.ruta("bueno.pem"), self.ruta("bueno.key")) as puerto:
            codigo, salida, _ = ejecutar("--servidor", f"127.0.0.1:{puerto}")
        self.assertEqual(codigo, 1)
        self.assertIn("no confía", salida)
        self.assertIn("no es para «127.0.0.1»", salida)

    def test_servidor_antiguo(self):
        if not ssl.HAS_TLSv1_1:
            self.skipTest("este equipo no tiene TLS 1.1")
        try:
            servidor = ServidorTLS(self.ruta("web.pem"), self.ruta("web.key"),
                                   ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1)
        except (ValueError, ssl.SSLError):
            self.skipTest("este equipo no permite TLS 1.1")
        with servidor as puerto:
            codigo, salida, errores = ejecutar(
                "--servidor", f"127.0.0.1:{puerto}", "--ca", self.ruta("ca.pem"))
        self.assertEqual((codigo, errores), (1, ""))
        self.assertIn("Acepta TLS 1.1", salida)
        self.assertIn("ninguna versión segura", salida)

    def test_servidor_apagado(self):
        with socket.create_server(("127.0.0.1", 0)) as libre:
            puerto = libre.getsockname()[1]
        codigo, _, errores = ejecutar("--servidor", f"127.0.0.1:{puerto}")
        self.assertEqual(codigo, 2)
        self.assertIn("Error:", errores)


if __name__ == "__main__":
    unittest.main()
