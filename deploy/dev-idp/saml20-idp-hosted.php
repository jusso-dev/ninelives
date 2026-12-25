<?php
// The test identity provider of docker-compose.dev.yml. Its own settings sign with SHA-1, which NineLives refuses.
// Its private key is part of a public image, so it must never be trusted by anything but a local test.
$metadata['__DYNAMIC:1__'] = array(
    'host' => '__DEFAULT__',
    'privatekey' => 'server.pem',
    'certificate' => 'server.crt',
    'auth' => 'example-userpass',
    'signature.algorithm' => 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
    'userid.attribute' => 'email',
);
