# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
from typing import (
    Dict,
    Optional,
)
import os
import sys

from slips_files.common.parsers.config_parser import ConfigParser
from webinterface.utils import (
    get_open_redis_ports_in_order,
    get_open_redis_servers,
)

# Import signals
from .signals import message_sent


class Database(object):
    """
    Database handler for web interface
    """

    def __init__(self):
        # Initialize database connections
        print("Initializing Database for web interface...")
        self.db = self.get_db_manager_obj()
        if not self.db:
            print("ERROR: Could not initialize database connection")
    
    def get_db_manager_obj(self, port: int = False) -> Optional[object]:
        """
        Create a database manager object
        """
        try:
            from slips_files.core.database.database_manager import DBManager
            from slips_files.core.output import Output
            
            print(f"Getting DBManager for port: {port}")
            
            if not port:
                # Get available redis ports
                ports = get_open_redis_ports_in_order()
                print(f"Available Redis ports: {ports}")
                if not ports:
                    print("Error: No open Redis ports found")
                    return None
                # connect to the last opened port
                last_opened_port = ports[-1]["redis_port"]
                port = last_opened_port
                print(f"Using Redis port: {port}")

            dbs: Dict[int, dict] = get_open_redis_servers()
            print(f"Open Redis servers: {list(dbs.keys())}")
            
            if str(port) not in dbs:
                print(f"Error: Port {port} not in open redis servers")
                return None
                
            output_dir = dbs[str(port)]["output_dir"]
            print(f"Output directory: {output_dir}")
            
            # Create logger
            logger = Output(
                stdout=os.path.join(output_dir, "slips.log"),
                stderr=os.path.join(output_dir, "errors.log"),
                slips_logfile=os.path.join(output_dir, "slips.log"),
                create_logfiles=False,
            )
            
            conf = ConfigParser()
            
            # Create DBManager - don't start Redis server, just connect to it
            dbm = DBManager(
                logger,
                output_dir,
                port,
                conf,
                os.getpid(),
                start_redis_server=False,  # Don't start Redis server
                start_sqlite=True,  # Start SQLite for flows
                flush_db=False,
            )
            
            print("DBManager created successfully")
            return dbm
            
        except ImportError as e:
            print(f"Error: Could not import DBManager: {e}")
            import traceback
            traceback.print_exc()
            return None
        except Exception as e:
            print(f"Error: Could not create DBManager: {e}")
            import traceback
            traceback.print_exc()
            return None
    
    def set_db(self, port):
        """Change the redis db we're connected to"""
        print(f"Changing database to port: {port}")
        self.db = self.get_db_manager_obj(port)


# Create global database instance
print("Creating global database instance...")
db_obj = Database()
db = db_obj.db if db_obj.db else None

if db:
    print("Database initialized successfully")
else:
    print("ERROR: Database initialization failed")


@message_sent.connect
def update_db(port):
    """is called when the user changes the used redis server from the web interface"""
    print(f"Signal received to update database to port: {port}")
    if db_obj:
        db_obj.set_db(port)

