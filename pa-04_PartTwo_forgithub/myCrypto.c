/*----------------------------------------------------------------------------
My Cryptographic Library

FILE:   myCrypto.c

Written By: 
     1- Noah Stultz
	 2- Philip Gatti
Submitted on: 
     12/1/26
----------------------------------------------------------------------------*/

#include "myCrypto.h"

//
//  ALL YOUR  CODE FORM  PREVIOUS PAs  and pLABs

//***********************************************************************
// pLAB-01
//***********************************************************************

void handleErrors( char *msg)
{
    fprintf( stderr , "\n%s\n" , msg ) ;
    ERR_print_errors_fp(stderr);
    exit(-1);
}


//-----------------------------------------------------------------------------
// Encrypt the plaint text stored at 'pPlainText' into the 
// caller-allocated memory at 'pCipherText'
// Caller must allocate sufficient memory for the cipher text
// Returns size of the cipher text in bytes

// For the following Encryption/Decryption, 
// use a 256-bit key and AES in CBC mode (with a 128-bit IV)
// Ensure the (key,IV) being used match the specified algorithm

// C O D E   F R O M   N O A H   P L A B - 0 2

unsigned encrypt( uint8_t *pPlainText, unsigned plainText_len, 
             const uint8_t *key, const uint8_t *iv, uint8_t *pCipherText )
{
    int status;
    unsigned len=0, encryptedLen=0;

    // Create and initialize context
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx)   handleErrors("encrypt: failed to create CTX");

    // Initialize the encryption operation
    status = EVP_EncryptInit_ex(ctx, ALGORITHM(), NULL, key, iv);
    if (status != 1)    handleErrors("encrypt: failed to EncryptInit_ex");

    // Call EncryptUpdate as many times as needed (e.g. inside a loop)
    // to perform regular encryption
    status = EVP_EncryptUpdate(ctx, pCipherText, &len, pPlainText, plainText_len);
    if (status != 1)    handleErrors("encrypt: failed to EncryptUpdate");
    encryptedLen += len;

    // If additional ciphertext may still be generated,
    // the pCipherText pointer must first be advanced forward
    pCipherText += len;

    // Finalize the encryption.
    status = EVP_EncryptFinal_ex(ctx, pCipherText, &len);
    if (status != 1)    handleErrors("encrypt: failed to EncryptFinal_ex");
    encryptedLen += len;    // len could be 0 if no additional ciphertext was generated

    /* Clean up */
    EVP_CIPHER_CTX_free(ctx);

    return encryptedLen;
}

//-----------------------------------------------------------------------------
// Decrypt the cipher text stored at 'pCipherText' into the 
// caller-allocated memory at 'pDecryptedText'
// Caller must allocate sufficient memory for the decrypted text
// Returns size of the decrypted text in bytes

unsigned decrypt( uint8_t *pCipherText, unsigned cipherText_len, 
                  const uint8_t *key, const uint8_t *iv, uint8_t *pDecryptedText)
{
    int status;
    unsigned len=0, decryptedLen=0;

    /* Create and initialize context */
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx)   handleErrors("decrypt: failed to create CTX");

    // Initialize the decryption operation.
    status = EVP_DecryptInit_ex(ctx, ALGORITHM(), NULL, key, iv);
    if (status != 1)    handleErrors("decrypt: failed to DecryptInit_ex");

    // Call DecryptUpdate as many times as needed (e.g. inside a loop)
    // to perform regular decryption
    status = EVP_DecryptUpdate(ctx, pDecryptedText, &len, pCipherText, cipherText_len);
    if (status != 1)    handleErrors("decrypt: failed to DecryptUdate");
    decryptedLen += len;

    // If additional decrypted text may still be generated,
    // the pDecryptedText pointer must first be advanced forward
    pDecryptedText += len;

    // Finalize the decryption.
    status = EVP_DecryptFinal_ex(ctx, pDecryptedText, &len);
    if (status != 1)    handleErrors("decrypt: failed to DecryptFinal_ex");
    decryptedLen += len;

    /* Clean up */
    EVP_CIPHER_CTX_free(ctx);

    return decryptedLen;
}


//-----------------------------------------------------------------------------


static unsigned char   plaintext [ PLAINTEXT_LEN_MAX ] , // Temporarily store plaintext
                       ciphertext[ CIPHER_LEN_MAX    ] , // Temporarily store outcome of encryption
                       decryptext[ DECRYPTED_LEN_MAX ] ; // Temporarily store decrypted text

// above arrays being static to resolve runtime stack size issue. 
// However, that makes the code non-reentrant for multithreaded application

//-----------------------------------------------------------------------------

int encryptFile( int fd_in, int fd_out, const uint8_t *key, const uint8_t *iv )
{
    EVP_CIPHER_CTX *ctx;
    int status = 0;
    int readBytes = 0, len = 0;
    int encryptedLen = 0;
    int written = 0;

    // Create and initialize the context
    ctx = EVP_CIPHER_CTX_new();
    if (!ctx)   handleErrors("encrypt: failed to encrypt");

    // Initialize the encryption operation
    status = EVP_EncryptInit_ex(ctx, ALGORITHM(), NULL, key, iv);
    if (status != 1)    handleErrors("encrypt: failed to EncryptInit_ex");

    // Call EncryptUpdate as many times as needed (e.g. inside a loop)
    // to perform regular encryption
    while ((readBytes = read (fd_in, plaintext, PLAINTEXT_LEN_MAX)) > 0) {
        status = EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, readBytes);
        if (status != 1)    handleErrors("encrypt: failed to EncryptUpdate");

        // Write to data out
        written = write (fd_out, ciphertext, len);
        if (written != len)  handleErrors("encrypt: failed to write");
        encryptedLen += len;
    }

    if (readBytes == -1)    handleErrors("encrypt: failed to read");

    // Finalize the encryption.
    status = EVP_EncryptFinal_ex(ctx, ciphertext, &len);
    if (status != 1)    handleErrors("encrypt: failed to EncryptFinal_ex");

    // If there is any left
    if (len > 0) {
        written = write(fd_out, ciphertext, len);
        if (written != len) handleErrors("encrypt: failed to write final block");
        encryptedLen += len;
    }
    
    /* Clean up */
    EVP_CIPHER_CTX_free(ctx);

    return encryptedLen;
}

//-----------------------------------------------------------------------------


int decryptFile( int fd_in, int fd_out, const uint8_t *key, const uint8_t *iv )
{
    EVP_CIPHER_CTX *ctx;
    int status = 0;
    int readBytes = 0, len = 0;
    int decryptedLen = 0;
    int written = 0;

    // Create and initialize the context
    ctx = EVP_CIPHER_CTX_new();
    if (!ctx)   handleErrors("decrypt: failed to initialize context");

    // Initialize the decryption operation
    status = EVP_DecryptInit_ex(ctx, ALGORITHM(), NULL, key, iv);
    if (status != 1)    handleErrors("decrypt: failed to DecryptInit_ex");

    // Call DecryptUpdate as many times as needed (e.g. inside a loop)
    // to perform regular encryption
    while ((readBytes = read (fd_in, ciphertext, CIPHER_LEN_MAX)) > 0) {
        status = EVP_DecryptUpdate(ctx, decryptext, &len, ciphertext, readBytes);
        if (status != 1)    handleErrors("decrypt: failed to DecryptUpdate");

        // Write to data out
        written = write (fd_out, decryptext, len);
        if (written != len)  handleErrors("decrypt: failed to write");
        decryptedLen += len;
    }

    if (readBytes == -1)    handleErrors("decrypt: failed to read");

    // Finalize the decryption.
    status = EVP_DecryptFinal_ex(ctx, decryptext, &len);
    if (status != 1)    handleErrors("decrypt: failed to DecryptFinal_ex");

    // Write any remaining
    if (len > 0) {
        written = write(fd_out, decryptext, len);
        if (written != len) handleErrors("decrypt: failed to write final block");
        decryptedLen += len;
    }
    
    /* Clean up */
    EVP_CIPHER_CTX_free(ctx);

    return decryptedLen;
}


//***********************************************************************
// pLAB-02
//***********************************************************************


EVP_PKEY *getRSAfromFile(char * filename, int public)
{
    FILE * fp = fopen(filename,"rb");
    if (fp == NULL)
    {
        fprintf( stderr , "getRSAfromFile: Unable to open RSA key file %s \n",filename);
        return NULL;    
    }

    EVP_PKEY *key = EVP_PKEY_new() ;
    if ( public )
        key = PEM_read_PUBKEY( fp, &key , NULL , NULL );
    else
        key = PEM_read_PrivateKey( fp , &key , NULL , NULL );
 
    fclose( fp );

    return key;
}

//***********************************************************************
// PA-02
//***********************************************************************
// Sign the 'inData' array into the 'sig' array using the private 'privKey'
// 'inLen' is the size of the input array in bytes.
// the '*sig' pointer will be allocated memory large enough to store the signature
// report the actual length in bytes of the result in 'sigLen' 
//
// Returns: 
//    1 on success, or 0 on ANY REASON OF FAILURE

int privKeySign( uint8_t **sig , size_t *sigLen , EVP_PKEY  *privKey , 
                 uint8_t *inData , size_t inLen ) 
{
    // Guard against incoming NULL pointers
    if (!sig || !sigLen || !privKey || !inData || !inLen)
        return 0;

    // Create and Initialize a context for RSA private-key signing
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(privKey, NULL);
    if (!ctx)
    {
        handleErrors("Creating context: failed to initialize context");
        return 0;
    }
    if (EVP_PKEY_sign_init(ctx) <= 0)
    {
        handleErrors("Creating context: failed to sign_init");
        EVP_PKEY_CTX_free( ctx );
        return 0;
    }
    if (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) <= 0)
    {
        handleErrors("Creating context: failed to pad");
        EVP_PKEY_CTX_free( ctx );
        return 0;
    }
    // Determine how big the size of the signature could be
    size_t cipherLen ;
    if (EVP_PKEY_sign(ctx, NULL, &cipherLen, inData, inLen) <= 0)
    {
        handleErrors("Signing: failed to determine size of signature");
        EVP_PKEY_CTX_free( ctx );
        return 0;
    }
    *sigLen = cipherLen;

    // Next allocate memory for the signature
    *sig = malloc (cipherLen);  
    if(!*sig)   handleErrors("Insufficient memory to sign the file");

    // Now, actually sign the inData using EVP_PKEY_sign( )
    if (EVP_PKEY_sign(ctx, *sig, sigLen, inData, inLen) <= 0)
    {
        handleErrors("Signing: failed to sign inData"); EVP_PKEY_CTX_free( ctx );
        free (*sig);
        EVP_PKEY_CTX_free( ctx );
        return 0;
    }
    // Finally, encrypt the input 'inData'using the private key

    // All is good
    EVP_PKEY_CTX_free( ctx );     // remember to do this if any failure is encountered above

    return 1;
}

//-----------------------------------------------------------------------------
// Verify that the provided signature in 'sig' when decrypted using 'pubKey' 
// matches the data in 'data'
// Returns 1 if they match, 0 otherwise

int pubKeyVerify( uint8_t *sig , size_t sigLen , EVP_PKEY  *pubKey 
           , uint8_t *data , size_t dataLen ) 
{
    // Guard against incoming NULL pointers
    if ( !sig ||  !pubKey  ||  !data  )
    {
        printf(  "\n******* pkeySign received some NULL pointers\n" ); 
        return 0 ; 
    }

    // Create and Initialize a context for RSA public-key signature verification
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pubKey, NULL);
    if (!ctx)
    {
        handleErrors("Creating context: failed to initialize context");
        return 0;
    }
    if (EVP_PKEY_verify_init(ctx) <= 0)
    {
        handleErrors("Creating context: failed to verify_init");
        EVP_PKEY_CTX_free( ctx );
        return 0;
    }
    if (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) <= 0)
    {
        handleErrors("Creating context: failed to pad");
        EVP_PKEY_CTX_free( ctx );
        return 0;
    }

    // Verify the signature vs the incoming data using this context
    int decision = EVP_PKEY_verify(ctx, sig, sigLen, data, dataLen);

    //  free any dynamically-allocated objects
    EVP_PKEY_CTX_free( ctx );

    return decision;

}

//-----------------------------------------------------------------------------


size_t fileDigest( int fd_in , int fd_out , uint8_t *digest )
// Read all the incoming data stream from the 'fd_in' file descriptor
// Apply the HASH_ALGORITHM() to compute the hash value of this incoming data into the array 'digest'
// If the file descriptor 'fd_out' is > 0, also write a copy of the incoming data stream file to 'fd_out'
// Returns actual size in bytes of the computed digest
{
    EVP_MD_CTX *mdCtx ;
    size_t nBytes ;
    unsigned int  mdLen = 0;

	// Use EVP_MD_CTX_new() to create new hashing context   
    mdCtx = EVP_MD_CTX_new();
    if (!mdCtx)
        return 0;

    // Initialize the context using EVP_DigestInit() so that it deploys 
	// the HASH_ALGORITHM() hashing function 
    EVP_DigestInit(mdCtx, HASH_ALGORITHM());

    char buffer[PLAINTEXT_LEN_MAX];
    while ( 1 )   // Loop until end-of input file
    {
        // Read a chunk of input from fd_in. Exit the loop when End-of-File is reached
        nBytes = read(fd_in, buffer, EVP_MAX_MD_SIZE);
        if (nBytes <= 0)
            break;

        EVP_DigestUpdate( mdCtx, buffer, nBytes);

        if ( fd_out > 0 ) // send the above chunk of data to fd_out
            write(fd_out, buffer, nBytes);
    }

    EVP_DigestFinal(mdCtx, digest, &mdLen);
    
    EVP_MD_CTX_destroy(mdCtx);

    return mdLen ;
}

//***********************************************************************
// PA-04  Part  One
//***********************************************************************

void exitError( char *errText )
{
    fprintf( stderr , "%s\n" , errText ) ;
    exit(-1) ;
}

//-----------------------------------------------------------------------------
// Utility to read Key/IV from a file
// Return:  1 on success, or 0 on failure

int getKeyFromFile( char *keyF , myKey_t *x )
{
    int   fd_key  ;
    
    fd_key = open( keyF , O_RDONLY )  ;
    if( fd_key == -1 ) 
    { 
        fprintf( stderr , "\nCould not open key file '%s'\n" , keyF ); 
        return 0 ; 
    }

    // first, read the symmetric encryption key
	if( SYMMETRIC_KEY_LEN  != read ( fd_key , x->key , SYMMETRIC_KEY_LEN ) ) 
    { 
        fprintf( stderr , "\nCould not read key from file '%s'\n" , keyF ); 
        return 0 ; 
    }

    // Next, read the Initialialzation Vector
    if ( INITVECTOR_LEN  != read ( fd_key , x->iv , INITVECTOR_LEN ) ) 
    { 
        fprintf( stderr , "\nCould not read the IV from file '%s'\n" , keyF ); 
        return 0 ; 
    }
	
    close( fd_key ) ;
    
    return 1;  //  success
}

//-----------------------------------------------------------------------------
// Allocate & Build a new Message #1 from Amal to the KDC 
// Where Msg1 is:  Len(A)  ||  A  ||  Len(B)  ||  B  ||  Na
// All Len(*) fields are size_t integers
// Set *msg1 to point at the newly built message
// Msg1 is not encrypted
// Returns the size (in bytes) of Message #1 

size_t MSG1_new ( FILE *log , uint8_t **msg1 , const char *IDa , const char *IDb , const Nonce_t Na )
{

    //  Check agains any NULL pointers in the arguments
    if ( !log || !msg1 || !IDa || !IDb) {
        fprintf( log , "One or more NULL pointers in arguments in MSG1_new() "
                       "... EXITING\n" );
        fflush( log ) ;  fclose( log ) ;
        exitError( "NULL pointers in arguments in MSG1_new()" );
    }

    // Null terminated!
    size_t  LenA    = strlen(IDa) + 1;
    size_t  LenB    = strlen(IDb) + 1;
    size_t  LenMsg1 = LENSIZE + LenA + LENSIZE + LenB + NONCELEN;
    size_t *lenPtr ; 
    uint8_t  *p ;

    // Allocate memory for msg1. MUST always check malloc() did not fail
    *msg1 = malloc(LenMsg1 * sizeof(char));
    if (!(*msg1)) {
        fprintf( log , "Out of Memory allocating %lu bytes for msg1 in MSG1_new() "
                       "... EXITING\n" , LenMsg1 );
        fflush( log ) ;  fclose( log ) ;
        exitError( "Out of Memory allocating msg1 in MSG1_new()" );
    }
    memset(*msg1, 0, LenMsg1);

    // Fill in Msg1:  Len( IDa )  ||  IDa   ||  Len( IDb )  ||  IDb   ||  Na
    p = *msg1;
    
	// use the pointer p to traverse through msg1 and fill the successive parts of the msg
    // First len(IDa) + IDa
    lenPtr = &LenA;
    memcpy(p, lenPtr, LENSIZE);
    p += LENSIZE;
    memcpy(p, IDa, *lenPtr);
    p += *lenPtr;

    // Next len(IDb) + IDb
    lenPtr = &LenB;
    memcpy(p, lenPtr, LENSIZE);
    p += LENSIZE;
    memcpy(p, IDb, *lenPtr);
    p += *lenPtr;

    // Next Na
    memcpy(p, (const char *)Na, NONCELEN);
    p += NONCELEN;

    fprintf( log , "The following new MSG1 ( %lu bytes ) has been created by MSG1_new ():\n" , LenMsg1 ) ;
    // BIO_dumpt the completed MSG1 indented 4 spaces to the right
    BIO_dump_indent_fp(log, *msg1, LenMsg1, 4);
    fprintf( log , "\n" ) ;
    
    return LenMsg1 ;
}

//-----------------------------------------------------------------------------
// Receive Message #1 by the KDC from Amal via the pipe's file descriptor 'fd'
// Parse the incoming msg1 into the values IDa, IDb, and Na

void  MSG1_receive( FILE *log , int fd , char **IDa , char **IDb , Nonce_t Na )
{

    //  Check agains any NULL pointers in the arguments
    if (!log || !IDa || !IDb) {
        fprintf( log , "One or more NULL pointers in arguments in MSG1_receive() "
                       "... EXITING\n" );
        fflush( log ) ;  fclose( log ) ;
        exitError( "NULL pointers in arguments in MSG1_receive()" );
    }

    size_t LenMsg1 = 0, LenA , LenB ;
	// Throughout this function, don't forget to update LenMsg1 as you receive its components
 
    // Read in the components of Msg1:  Len(IDa)  ||  IDa  ||  Len(IDb)  ||  IDb  ||  Na

    // 1) Read Len(ID_A)  from the pipe ... But on failure to read Len(IDa): 
    if (read(fd, &LenA, LENSIZE) <= 0)
    {
        fprintf( log , "Unable to receive all %lu bytes of Len(IDA) "
                       "in MSG1_receive() ... EXITING\n" , LENSIZE );
        
        fflush( log ) ;  fclose( log ) ;   
        exitError( "Unable to receive all bytes LenA in MSG1_receive()" );
    }
    LenMsg1 += LENSIZE;
    
    // 2) Allocate memory for ID_A ... But on failure to allocate memory:
    *IDa = malloc(LenA * sizeof(char) + 1);
    if (!IDa) {
        fprintf( log , "Out of Memory allocating %lu bytes for IDA in MSG1_receive() "
                       "... EXITING\n" , LenA );
        fflush( log ) ;  fclose( log ) ;
        exitError( "Out of Memory allocating IDA in MSG1_receive()" );
    }

 	// On failure to read ID_A from the pipe
    if (read(fd, *IDa, LenA) != LenA)
    {
        fprintf( log , "Out of Memory allocating %lu bytes for IDA in MSG1_receive() "
                       "... EXITING\n" , LenA );
        fflush( log ) ;  fclose( log ) ;
        exitError( "Out of Memory allocating IDA in MSG1_receive()" );
    }
    (*IDa)[LenA] = '\0';
    LenMsg1 += LenA;

    // 3) Read Len( ID_B )  from the pipe    But on failure to read Len( ID_B ):
    if (read(fd, &LenB, LENSIZE) != LENSIZE)
    {
        fprintf( log , "Unable to receive all %lu bytes of Len(IDB) "
                       "in MSG1_receive() ... EXITING\n" , LENSIZE );
        
        fflush( log ) ;  fclose( log ) ;   
        exitError( "Unable to receive all bytes of LenB in MSG1_receive()" );
    }
    LenMsg1 += LENSIZE;

    // 4) Allocate memory for ID_B    But on failure to allocate memory:
    *IDb = malloc(LenB * sizeof(char) + 1);
    if (!IDb) {
        fprintf( log , "Out of Memory allocating %lu bytes for IDB in MSG1_receive() "
                       "... EXITING\n" , LenB );
        fflush( log ) ;  fclose( log ) ;
        exitError( "Out of Memory allocating IDB in MSG1_receive()" );
    }

 	// Now, read IDb ... But on failure to read ID_B from the pipe
    if (read(fd, *IDb, LenB) != LenB)
    {
        fprintf( log , "Unable to receive all %lu bytes of IDB in MSG1_receive() "
                       "... EXITING\n" , LenB );
        fflush( log ) ;  fclose( log ) ;
        exitError( "Unable to receive all bytes of IDB in MSG1_receive()" );
    }
    (*IDb)[LenB] = '\0';
    LenMsg1 += LenB;
    
    // 5) Read Na   But on failure to read Na from the pipe
    if (read(fd, Na, NONCELEN) != NONCELEN)
    {
        fprintf( log , "Unable to receive all %lu bytes of Na "
                       "in MSG1_receive() ... EXITING\n" , NONCELEN );
        fflush( log ) ;  fclose( log ) ;   
        exitError( "Unable to receive all bytes of Na in MSG1_receive()" );
    }
    LenMsg1 += NONCELEN;
 
    fprintf( log , "MSG1 ( %lu bytes ) has been received"
                   " on FD %d by MSG1_receive():\n" ,  LenMsg1 , fd  ) ;   
    fflush( log ) ;

    return ;
}


//***********************************************************************
// PA-04   Part  TWO
//***********************************************************************
/*  Use these static arrays from PA-01 earlier

static unsigned char   plaintext [ PLAINTEXT_LEN_MAX ] , // Temporarily store plaintext
                       ciphertext[ CIPHER_LEN_MAX    ] , // Temporarily store outcome of encryption
                       decryptext[ DECRYPTED_LEN_MAX ] ; // Temporarily store decrypted text

// above arrays being static to resolve runtime stack size issue. 
// However, that makes the code non-reentrant for multithreaded application

*/

// Also, use this new one for your convenience
static unsigned char   ciphertext2[ CIPHER_LEN_MAX    ] ; // Temporarily store outcome of encryption

//-----------------------------------------------------------------------------
// Build a new Message #2 from the KDC to Amal
// Where Msg2 before encryption:  Ks || L(IDb) || IDb  || Na || L(TktCipher) || TktCipher
// All L() fields are size_t integers
// Set *msg2 to point at the newly built message
// Log milestone steps to the 'log' file for debugging purposes
// Returns the size (in bytes) of the encrypted (using Ka) Message #2  

size_t MSG2_new( FILE *log , uint8_t **msg2, const myKey_t *Ka , const myKey_t *Kb , 
                   const myKey_t *Ks , const char *IDa , const char *IDb  , Nonce_t *Na )
{

    //  Check agains any NULL pointers in the arguments
    if ( !log || !msg2 || !Ka || !Kb || !Ks || !IDa || !IDb || !Na) {
        fprintf( log , "One or more NULL pointers in arguments in MSG2_new() "
                       "... EXITING\n" );
        fflush( log ) ;  fclose( log ) ;
        exitError( "NULL pointers in arguments in MSG2_new()" );
    }

    size_t LenIDa = strlen(IDa) + 1;
    size_t LenIDb = strlen(IDb) + 1;
    size_t LenMsg2E = 0, LenMsg2P = 0  ;
    
    //---------------------------------------------------------------------------------------
    // Construct TktPlain = { Ks  || L(IDa)  || IDa }
    // in the global scratch buffer plaintext[]
    memcpy(&plaintext[LenMsg2P], Ks, KEYSIZE);
    LenMsg2P += KEYSIZE;
    memcpy(&plaintext[LenMsg2P], &LenIDa, LENSIZE);
    LenMsg2P += LENSIZE;
    memcpy(&plaintext[LenMsg2P], IDa, LenIDa);
    LenMsg2P += LenIDa;

    // Use that global array as a scratch buffer for building the plaintext of the ticket
    // Compute its encrypted version in the global scratch buffer ciphertext[]
    size_t tktLen = encrypt(plaintext, LenMsg2P, Kb->key, Kb->iv, ciphertext);

    // Now, set TktCipher = encrypt( Kb , plaintext );
    // Store the result in the global scratch buffer ciphertext[]
    fprintf(log, "Plaintext Ticket (%lu Bytes) is\n", LenMsg2P);
    BIO_dump_indent_fp(log, &plaintext, LenMsg2P, 4);
    fprintf(log, "\n");

    //---------------------------------------------------------------------------------------
    // Construct the rest of Message 2 then encrypt it using Ka
    // MSG2 plain = {  Ks || L(IDb) || IDb  ||  Na || L(TktCipher) || TktCipher }

    // Fill in Msg2 Plaintext:  Ks || L(IDb) || IDb  ||  Na || lenTktCipher) || TktCipher
    // Reuse that global array plaintext[] as a scratch buffer for building the plaintext of the MSG2
    LenMsg2P = 0;
    memcpy(&plaintext[LenMsg2P], Ks, KEYSIZE); // The Session Key
    LenMsg2P += KEYSIZE;
    memcpy(&plaintext[LenMsg2P], &LenIDb, LENSIZE); // The length of the IDb
    LenMsg2P += LENSIZE;
    memcpy(&plaintext[LenMsg2P], IDb, LenIDb); // The IDb
    LenMsg2P += LenIDb;
    memcpy(&plaintext[LenMsg2P], Na, NONCELEN); // The Nonce
    LenMsg2P += NONCELEN;
    memcpy(&plaintext[LenMsg2P], &tktLen, LENSIZE); // The encrypted tickets length
    LenMsg2P += LENSIZE;
    memcpy(&plaintext[LenMsg2P], &ciphertext, tktLen); // The encrypted ticket
    LenMsg2P += tktLen;

    // Now, encrypt Message 2 using Ka. 
    // Use the global scratch buffer ciphertext2[] to collect the results
    LenMsg2E = encrypt(plaintext, LenMsg2P, Ka->key, Ka->iv, ciphertext2);

    // allocate memory on behalf of the caller for a copy of MSG2 ciphertext
    *msg2 = malloc(LenMsg2E);
    if (!(*msg2)) {
        fprintf( log , "Out of Memory allocating %lu bytes for msg2 in MSG2_new() "
                       "... EXITING\n" , LenMsg2E );
        fflush( log ) ;  fclose( log ) ;
        exitError( "Out of Memory allocating msg2 in MSG2_new()" );
    }
    memset(*msg2, 0, LenMsg2E);

    // Copy the encrypted ciphertext to Caller's msg2 buffer.
    memcpy(*msg2, &ciphertext2, LenMsg2E);

    fprintf( log , "The following Encrypted MSG2 ( %lu bytes ) has been"
                   " created by MSG2_new():  \n" ,  LenMsg2E  ) ;
    BIO_dump_indent_fp( log , *msg2 ,  LenMsg2E  , 4 ) ;    fprintf( log , "\n" ) ;    

    fprintf( log ,"This is the content of MSG2 ( %lu Bytes ) before Encryption:\n" , LenMsg2P  );  
    fprintf( log ,"    Ks { key + IV } (%lu Bytes) is:\n" , KEYSIZE );
    BIO_dump_indent_fp ( log ,  Ks  ,  KEYSIZE  , 4 ) ;  fprintf( log , "\n") ; 

    fprintf( log ,"    IDb (%lu Bytes) is:\n" , LenIDb);
    BIO_dump_indent_fp ( log ,  IDb  ,  LenIDb  , 4 ) ;  fprintf( log , "\n") ; 

    fprintf( log ,"    Na (%lu Bytes) is:\n" , NONCELEN);
    BIO_dump_indent_fp ( log ,  Na  ,  NONCELEN  , 4 ) ;  fprintf( log , "\n") ; 

    fprintf( log ,"    Encrypted Ticket (%lu Bytes) is\n" ,  tktLen );
    BIO_dump_indent_fp ( log ,  ciphertext  ,  tktLen  , 4 ) ;  fprintf( log , "\n") ; 

    fflush( log ) ;    
    
    return LenMsg2E ;    

}

//-----------------------------------------------------------------------------
// Receive Message #2 by Amal from by the KDC
// Parse the incoming msg2 into the component fields 
// *Ks, *IDb, *Na and TktCipher = Encr{ L(Ks) || Ks  || L(IDa)  || IDa }

void MSG2_receive( FILE *log , int fd , const myKey_t *Ka , myKey_t *Ks, char **IDb , 
                       Nonce_t *Na , size_t *lenTktCipher , uint8_t **tktCipher )
{
    //  Check agains any NULL pointers in the arguments
    if (!log || !Ka || !Ks || !IDb || !Na || !lenTktCipher || !tktCipher) {
        fprintf( log , "One or more NULL pointers in arguments in MSG2_receive() "
                       "... EXITING\n" );
        fflush( log ) ;  fclose( log ) ;
        exitError( "NULL pointers in arguments in MSG2_receive()" );
    }

    size_t LenMsg2Cipher, LenB;

    // Get the length of the msg2 ciphertext
    if (read(fd, &LenMsg2Cipher, LENSIZE) != LENSIZE)
    {
        fprintf( log , "Unable to receive all %zu bytes of LenMsg2Cipher "
                       "in MSG2_receive() ... EXITING\n", LENSIZE);
        
        fflush( log ) ;  fclose( log ) ;   
        exitError( "Unable to receive all bytes of LenMsg2Cipher in MSG2_receive()" );
    }

    // Get the msg2 ciphertext
    if (read(fd, ciphertext2, LenMsg2Cipher) != LenMsg2Cipher)
    {
        fprintf( log , "Unable to receive all %zu bytes of the msg2 ciphertext "
                       "in MSG2_receive() ... EXITING\n", LenMsg2Cipher);
        
        fflush( log ) ;  fclose( log ) ;   
        exitError( "Unable to receive all bytes of the msg2 ciphertext in MSG2_receive()" );
    }

    fprintf( log ,"MSG2_receive() got the following Encrypted MSG2 ( %lu bytes ) Successfully\n" 
                 , LenMsg2Cipher );
    BIO_dump_indent_fp(log, ciphertext2, LenMsg2Cipher, 4);
    fprintf(log, "\n");
    fflush(log);

    // Decrypt ciphertext so the plaintext can be parsed for correct information
    decrypt(ciphertext2, LenMsg2Cipher, Ka->key, Ka->iv, decryptext);
    uint8_t *msg2 = decryptext; // parse the decrypted plaintext

    // Ks
    memcpy(Ks, msg2, KEYSIZE);
    msg2 += KEYSIZE;

    // Len(ID_B) 
    memcpy(&LenB, msg2, LENSIZE);
    msg2 += LENSIZE;

    // Allocate memory for ID_B ... But on failure to allocate memory: 
    *IDb = malloc(LenB + 1);
    if (!IDb) {
        fprintf( log , "Out of Memory allocating %lu bytes for IDb in MSG2_receive() "
                       "... EXITING\n" , LenB );
        fflush( log ) ;  fclose( log ) ;
        exitError( "Out of Memory allocating IDb in MSG2_receive()" );
    }

    // ID_B
    memcpy(*IDb, msg2, LenB);
    (*IDb)[LenB] = '\0';
    msg2 += LenB;

    // Na
    memcpy(Na, msg2, NONCELEN);
    msg2 += NONCELEN;

    // Len(Ticket)
    memcpy(lenTktCipher, msg2, LENSIZE);
    msg2 += LENSIZE;

    // Allocate memory for tktCipher ... But on failure to allocate memory: 
    *tktCipher = malloc(*lenTktCipher);
    if (!tktCipher) {
        fprintf( log , "Out of Memory allocating %lu bytes for tktCipher in MSG2_receive() "
                       "... EXITING\n" , *lenTktCipher );
        fflush( log ) ;  fclose( log ) ;
        exitError( "Out of Memory allocating tktCipher in MSG2_receive()" );
    }

    // tktCipher
    memcpy(*tktCipher, msg2, *lenTktCipher);
    msg2 += *lenTktCipher;
}

//-----------------------------------------------------------------------------
// Build a new Message #3 from Amal to Basim
// MSG3 = {  L(TktCipher)  || TktCipher  ||  Na2  }
// No further encryption is done on MSG3
// Returns the size of Message #3  in bytes

size_t MSG3_new( FILE *log , uint8_t **msg3 , const size_t lenTktCipher , const uint8_t *tktCipher,  
                   const Nonce_t *Na2 )
{
    //  Check agains any NULL pointers in the arguments
    if ( !log || !msg3 || !lenTktCipher || !tktCipher || !Na2) {
        fprintf( log , "One or more NULL pointers in arguments in MSG3_new() "
                       "... EXITING\n" );
        fflush( log ) ;  fclose( log ) ;
        exitError( "NULL pointers in arguments in MSG3_new()" );
    }

    size_t    LenMsg3 = 0 ;

    // Create message 3
    memcpy(&plaintext[LenMsg3], &lenTktCipher, LENSIZE);
    LenMsg3 += LENSIZE;
    memcpy(&plaintext[LenMsg3], tktCipher, lenTktCipher);
    LenMsg3 += lenTktCipher;
    memcpy(&plaintext[LenMsg3], Na2, NONCELEN);
    LenMsg3 += NONCELEN;

    // allocate memory for Message 3 (This must be done for the memory allocation in amal to work)
    *msg3 = malloc(LenMsg3);
    if (!(*msg3)) {
        fprintf( log , "Out of Memory allocating %lu bytes for msg3 in MSG3_new() "
                       "... EXITING\n" , LenMsg3 );
        fflush( log ) ;  fclose( log ) ;
        exitError( "Out of Memory allocating msg3 in MSG3_new()" );
    }
    memset(*msg3, 0, LenMsg3);

    memcpy(*msg3, &plaintext, LenMsg3);

    fprintf( log , "The following MSG3 ( %lu bytes ) has been created by "
                   "MSG3_new ():\n" , LenMsg3 ) ;
    BIO_dump_indent_fp( log , *msg3 , LenMsg3 , 4 ) ;    fprintf( log , "\n" ) ;    
    fflush( log ) ;    

    return( LenMsg3 ) ;

}

//-----------------------------------------------------------------------------
// Receive Message #3 by Basim from Amal
// Parse the incoming msg3 into its components Ks , IDa , and Na2
// The buffers for Kb, Ks, and Na2 are pre-created by the caller
// The value of Kb is set by the caller
// The buffer for IDA is to be allocated here into *IDa

void MSG3_receive( FILE *log , int fd , const myKey_t *Kb , myKey_t *Ks , char **IDa , Nonce_t *Na2 )
{
    //  Check agains any NULL pointers in the arguments
    if (!log || fd < 0 || !Kb || !Ks || !IDa || !Na2) {
        fprintf( log , "One or more NULL pointers in arguments in MSG3_receive() "
                       "... EXITING\n" );
        fflush( log ) ;  fclose( log ) ;
        exitError( "NULL pointers in arguments in MSG3_receive()" );
    }

    size_t lenTktCipher = 0, lenTktPlain = 0, LenIDa = 0;

    // Get the msg3 from the file descriptor
    // lenTktCipher
    if (read(fd, &lenTktCipher, LENSIZE) != LENSIZE)
    {
        fprintf( log , "Unable to receive all %zu bytes of the lenTktCipher "
                       "in MSG3_receive() ... EXITING\n", LENSIZE);
        
        fflush( log ) ;  fclose( log ) ;   
        exitError( "Unable to receive all bytes of the lenTktCipher in MSG3_receive()" );
    }
    // TktCipher
    if (read(fd, ciphertext, lenTktCipher) != lenTktCipher)
    {
        fprintf( log , "Unable to receive all %zu bytes of the TktCipher "
                       "in MSG3_receive() ... EXITING\n", lenTktCipher);
        
        fflush( log ) ;  fclose( log ) ;   
        exitError( "Unable to receive all bytes of the TktCipher in MSG3_receive()" );
    }
    // Na2
    if (read(fd, Na2, NONCELEN) != NONCELEN)
    {
        fprintf( log , "Unable to receive all %zu bytes of the Na2 "
                       "in MSG3_receive() ... EXITING\n", NONCELEN);
        
        fflush( log ) ;  fclose( log ) ;   
        exitError( "Unable to receive all bytes of the Na2 in MSG3_receive()" );
    }

    fprintf( log ,"The following Encrypted TktCipher ( %lu bytes ) was received by MSG3_receive()\n" 
                 , lenTktCipher  );
    BIO_dump_indent_fp( log , ciphertext , lenTktCipher , 4 ) ;   fprintf( log , "\n");
    fflush( log ) ;

    // Decrypt the Ticket
    decrypt(ciphertext, lenTktCipher, Kb->key, Kb->iv, decryptext);
    uint8_t *tktdecrypted = decryptext; // The decrypted ticket

    // Ks
    memcpy(Ks, &tktdecrypted[lenTktPlain], KEYSIZE);
    lenTktPlain += KEYSIZE;

    // Len IDa
    memcpy(&LenIDa, &tktdecrypted[lenTktPlain], LENSIZE);
    lenTktPlain += LENSIZE;

    // Allocate memory for ID_A ... But on failure to allocate memory: 
    *IDa = malloc(LenIDa + 1);
    if (!*IDa) {
        fprintf( log , "Out of Memory allocating %lu bytes for IDa in MSG3_receive() "
                       "... EXITING\n" , LenIDa );
        fflush( log ) ;  fclose( log ) ;
        exitError( "Out of Memory allocating IDa in MSG3_receive()" );
    }

    // IDa
    memcpy(*IDa, &tktdecrypted[lenTktPlain], LenIDa);
    (*IDa)[LenIDa] = '\0';
    lenTktPlain += LenIDa;

    fprintf( log ,"Here is the Decrypted Ticket ( %lu bytes ) in MSG3_receive():\n" , lenTktPlain ) ;
    BIO_dump_indent_fp( log , decryptext , lenTktPlain , 4 ) ;   fprintf( log , "\n");
    fflush( log ) ;

}

//-----------------------------------------------------------------------------
// Build a new Message #4 from Basim to Amal
// MSG4 = Encrypt( Ks ,  { fNa2 ||  Nb }   )
// A new buffer for *msg4 is allocated here
// All other arguments have been initialized by caller

// Returns the size of Message #4 after being encrypted by Ks in bytes

size_t  MSG4_new( FILE *log , uint8_t **msg4, const myKey_t *Ks , Nonce_t *fNa2 , Nonce_t *Nb )
{

    //  Check agains any NULL pointers in the arguments
    if ( !log || !msg4 || !Ks || !fNa2 || !Nb ) {
        fprintf( log , "One or more NULL pointers in arguments in MSG4_new() "
                       "... EXITING\n" );
        fflush( log ) ;  fclose( log ) ;
        exitError( "NULL pointers in arguments in MSG4_new()" );
    }

    size_t LenMsg4 = 0;
    size_t LenMsg4E = 0;

    // Construct MSG4 Plaintext = { f(Na2)  ||  Nb }
    // Use the global scratch buffer plaintext[] for MSG4 plaintext and fill it in with component values
    memcpy(&plaintext[LenMsg4], fNa2, NONCELEN);
    LenMsg4 += NONCELEN;
    memcpy(&plaintext[LenMsg4], Nb, NONCELEN);
    LenMsg4 += NONCELEN;

    // Now, encrypt MSG4 plaintext using the session key Ks;
    // Use the global scratch buffer ciphertext[] to collect the result. Make sure it fits.

    LenMsg4E = encrypt(plaintext, LenMsg4, Ks->key, Ks->iv, ciphertext2);

    // Now allocate a buffer for the caller, and copy the encrypted MSG4 to it
    *msg4 = malloc( sizeof(uint8_t) * LenMsg4E ) ;

    if (!(*msg4)) {
        fprintf( log , "Out of Memory allocating %lu bytes for msg4 in MSG4_new() "
                       "... EXITING\n" , LenMsg4E );
        fflush( log ) ;  fclose( log ) ;
        exitError( "Out of Memory allocating msg4 in MSG4_new()" );
    }
    memcpy(*msg4, ciphertext2, LenMsg4E);
    
    fprintf( log , "The following Encrypted MSG4 ( %lu bytes ) has been"
                   " created by MSG4_new ():  \n" , LenMsg4E ) ;
    BIO_dump_indent_fp( log , *msg4 , LenMsg4E, 4 ) ;
    fprintf(log, "\n"); fflush(log);

    return LenMsg4E ;
}

//-----------------------------------------------------------------------------
// Receive Message #4 by Amal from Basim
// Parse the incoming encrypted msg4 into the values rcvd_fNa2 and Nb

void  MSG4_receive( FILE *log , int fd , const myKey_t *Ks , Nonce_t *rcvd_fNa2 , Nonce_t *Nb )
{

    //  Check agains any NULL pointers in the arguments
    if (!log || fd < 0 || !Ks || !rcvd_fNa2 || !Nb) {
        fprintf( log , "One or more NULL pointers in arguments in MSG4_receive() "
                       "... EXITING\n" );
        fflush( log ) ;  fclose( log ) ;
        exitError( "NULL pointers in arguments in MSG4_receive()" );
    }

    size_t LenMsg4;
    // Get the LenMsg4 from the file descriptor
    if (read(fd, &LenMsg4, LENSIZE) != LENSIZE)
    {
        fprintf( log , "Unable to receive all %zu bytes of the LenMsg4 "
                       "in MSG4_receive() ... EXITING\n", LENSIZE);
        
        fflush( log ) ;  fclose( log ) ;   
        exitError( "Unable to receive all bytes of the LenMsg4 in MSG4_receive()" );
    }
    // Msg4
    if (read(fd, ciphertext, LenMsg4) != LenMsg4)
    {
        fprintf( log , "Unable to receive all %zu bytes of the Msg4Cipher "
                       "in MSG4_receive() ... EXITING\n", LenMsg4);
        
        fflush( log ) ;  fclose( log ) ;   
        exitError( "Unable to receive all bytes of the Msg4 in MSG4_receive()" );
    }

    fprintf( log ,"The following Encrypted MSG4 ( %lu bytes ) was received:\n" 
                 , LenMsg4  );
    BIO_dump_indent_fp( log , ciphertext , LenMsg4 , 4 ) ;   fprintf( log , "\n\n");
    fflush( log ) ;

    // Decrypt the message
    size_t LenMsg4Plain = decrypt(ciphertext, LenMsg4, Ks->key, Ks->iv, decryptext);
    uint8_t *Msg4D = decryptext; // The decrypted message

    // rcvd_fNa2
    memcpy(*rcvd_fNa2, Msg4D, NONCELEN);

    // Nb
    memcpy(*Nb, &Msg4D[NONCELEN], NONCELEN);

}

//-----------------------------------------------------------------------------
// Build a new Message #5 from Amal to Basim
// A new buffer for *msg5 is allocated here
// MSG5 = Encr( Ks  ,  { fNb }  )
// All other arguments have been initialized by caller
// Returns the size of Message #5  in bytes

size_t  MSG5_new( FILE *log , uint8_t **msg5, const myKey_t *Ks ,  Nonce_t *fNb )
{
    if ( !log || !msg5 || !Ks || !fNb ) {
        fprintf( log , "One or more NULL pointers in arguments in MSG5_new() "
                       "... EXITING\n" );
        fflush( log ) ;  fclose( log ) ;
        exitError( "NULL pointers in arguments in MSG5_new()" );
    }

    size_t  eLen ;

    // Construct MSG5 Plaintext  = {  f(Nb)  }
    // Use the global scratch buffer plaintext[] for MSG5 plaintext. Make sure it fits 
    if (sizeof(plaintext) < NONCELEN) {
        fprintf( log , "Unable to write all %zu bytes of the fNb "
                       "in MSG5_new() ... EXITING\n", NONCELEN);
        
        fflush( log ) ;  fclose( log ) ;
        exitError( "Unable to write all bytes of the fNb in MSG5_new()" );
    }
    memcpy (plaintext, &fNb[0], NONCELEN);

    // Now, encrypt( Ks , {plaintext} );
    // Use the global scratch buffer ciphertext[] to collect result. Make sure it fits.
    eLen = encrypt(
        plaintext, NONCELEN, Ks->key, Ks->iv, ciphertext);

    // Now allocate a buffer for the caller, and copy the encrypted MSG5 to it
    *msg5 = malloc( sizeof(uint8_t) * eLen ) ;
    if ( !*msg5 ) {
        fprintf( log , "Out of Memory allocating %lu bytes for msg5 in MSG5_new() "
                       "... EXITING\n" , eLen );
        fflush( log ) ;  fclose( log ) ;
        exitError( "Out of Memory allocating msg5 in MSG5_new()" );
    }

    memcpy(*msg5, ciphertext, eLen);

    fprintf( log , "The following Encrypted MSG5 ( %lu bytes ) has been"
                   " created by MSG5_new ():  \n" , eLen ) ;
    BIO_dump_indent_fp( log , *msg5 , eLen , 4 ) ;    fprintf( log , "\n" ) ;    
    fflush( log ) ;

    return eLen ;

}

//-----------------------------------------------------------------------------
// Receive Message 5 by Basim from Amal
// Parse the incoming msg5 into the value fNb

void  MSG5_receive( FILE *log , int fd , const myKey_t *Ks , Nonce_t *fNb )
{

    size_t    LenMSG5cipher = 0;
    
    // Read Len( Msg5 ) followed by reading Msg5 itself
    // Always make sure read() and write() succeed
    // Use the global scratch buffer ciphertext[] to receive encrypted MSG5.
    // Make sure it fits.

    // Get the LenMsg5 from the file descriptor
    if (!(read(fd, &LenMSG5cipher, LENSIZE) <= LENSIZE))
    {
        fprintf( log , "Unable to receive all %zu bytes of the LenMsg5 "
                       "in MSG5_receive() ... EXITING\n", LENSIZE);
        
        fflush( log ) ;  fclose( log ) ;   
        exitError( "Unable to receive all bytes of the LenMsg5 in MSG5_receive()" );
    }
    // Msg5
    if (read(fd, ciphertext, LenMSG5cipher) != LenMSG5cipher)
    {
        fprintf( log , "Unable to receive all %zu bytes of the Msg5Cipher "
                       "in MSG5_receive() ... EXITING\n", LenMSG5cipher);
        
        fflush( log ) ;  fclose( log ) ;   
        exitError( "Unable to receive all bytes of the Msg5 in MSG5_receive()" );
    }


    fprintf( log ,"The following Encrypted MSG5 ( %lu bytes ) has been received:\n" , LenMSG5cipher );
    BIO_dump_indent_fp( log , ciphertext , LenMSG5cipher , 4 ) ;   fprintf( log , "\n");
    fflush( log ) ;

    // Now, Decrypt MSG5 using Ks
    // Use the global scratch buffer decryptext[] to collect the results of decryption
    // Make sure it fits

    if (sizeof(decryptext) < NONCELEN) {
        fprintf( log , "Unable to write all %zu bytes of the decrypted MSG5 "
                       "in MSG5_receive() ... EXITING\n", NONCELEN);
        
        fflush( log ) ;  fclose( log ) ;
        exitError( "Unable to write all bytes of the decrypted MSG5 in MSG5_receive()" );
    }
    size_t LenMSG5decr = decrypt(
        ciphertext, LenMSG5cipher, Ks->key, Ks->iv, decryptext);

    // Parse MSG5 into its components f( Nb )

    memcpy(fNb, decryptext, LenMSG5decr);

}

//-----------------------------------------------------------------------------
// Utility to compute r = F( n ) for Nonce_t objects
// For our purposes, F( n ) = ( n + 1 ) mod  2^b  
// where b = number of bits in a Nonce_t object
// The value of the nonces are interpretted as BIG-Endian unsigned integers
void     fNonce( Nonce_t r , Nonce_t n )
{
    // Note that the nonces are store in Big-Endian byte order
    // This affects how you do arithmetice on the noces, e.g. when you add 1
    // line converts to little endian, adds one, converts back to big endian
    r[0] = htonl(ntohl(n[0]) + 1);
}
