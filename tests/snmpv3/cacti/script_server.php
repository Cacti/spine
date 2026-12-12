<?php
/*
 +-------------------------------------------------------------------------+
 | Copyright (C) 2004-2026 The Cacti Group                                 |
 |                                                                         |
 | This program is free software; you can redistribute it and/or           |
 | modify it under the terms of the GNU Lesser General Public License      |
 | as published by the Free Software Foundation; either version 2.1       |
 | of the License, or (at your option) any later version.                  |
 +-------------------------------------------------------------------------+
 */

/* Minimal Cacti script-server protocol fixture for Spine integration tests. */

/* PHP can print notices from the server's includes ahead of the banner. */
fwrite(STDOUT, "PHP Notice:  Undefined index: fixture in /var/www/html/cacti/include/global.php on line 1\n");
fwrite(STDOUT, "PHP Warning:  fixture warning in /var/www/html/cacti/include/global.php on line 2\n");
fwrite(STDOUT, "Started\n");
fflush(STDOUT);

while (($line = fgets(STDIN)) !== false) {
	$command = trim($line);
	if ($command === 'quit') {
		break;
	}

	if ($command === 'ss_test.php ss_multi 1') {
		/* A function that answers with more than one line. */
		fwrite(STDOUT, "17\n18\n");
	} elseif ($command === 'ss_test.php ss_late 1') {
		/* A function that prints a stray line after its answer was read. */
		fwrite(STDOUT, "17\n");
		fflush(STDOUT);
		usleep(200000);
		fwrite(STDOUT, "18\n");
	} else {
		fwrite(STDOUT, $command === 'ss_test.php ss_value 1' ? "42\n" : "U\n");
	}
	fflush(STDOUT);
}
