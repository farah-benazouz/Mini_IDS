
from scapy.all import sniff


class PacketCapture:
    def __init__(self, interface=None, packet_callback=None):
        self.interface = interface
        self.packet_callback = packet_callback

    def start_capture(self):
        print("Démarrage de la capture réseau...")

        try:
            sniff(
                iface=self.interface,
                prn=self.packet_callback,
                store=False
            )
        except PermissionError:
            print("Erreur : droits administrateur nécessaires.")
        except Exception as error:
            print("Erreur pendant la capture :", error)

    def stop_capture(self):
        print("La capture s'arrêtera lorsque le processus sera interrompu.")
