/*----------------------------------------------------------------------------
pa-04_PartTwo:  Intro to Enhanced Needham-Schroeder Key-Exchange with TWO-way Authentication

FILE:   amal.c

Written By: 
     1- Noah Stultz
	 2- Philip Gatti
Submitted on: 
     12/1/26
----------------------------------------------------------------------------*/

#include <linux/random.h>
#include <time.h>
#include <stdlib.h>

#include "../myCrypto.h"

// Generate random nonces for Amal
void  getNonce4Amal( int which , Nonce_t  value )
{
	// Normally we generate random nonces using
	// RAND_bytes( (unsigned char *) value , NONCELEN  );
	// However, for grading purpose, we will use fixed values

	switch ( which ) 
	{
		case 1:		// the first nonce
			value[0] = 0x11223344 ;
			break ;

		case 2:		// the second nonce
			value[0] = 0xaabbccdd ;		
			break ;

		default:	// Invalid agrument. Must be either 1 or 2
			fprintf( stderr , "\n\nAmal trying to create an Invalid nonce\n exiting\n\n");
			exit(-1);
	}
}
	
//*************************************
// The Main Loop
//*************************************
int main ( int argc , char * argv[] )
{
    int      fd_A2K , fd_K2A , fd_A2B , fd_B2A  ;
    FILE    *log ;

    char *developerName = "Code by Stultz and Gatti" ;

    fprintf( stdout , "Starting Amal's      %s.\n" , developerName  ) ;
    
    if( argc < 5 )
    {
        printf("\nMissing command-line file descriptors: %s <getFr. KDC> <sendTo KDC> "
               "<getFr. Basim> <sendTo Basim>\n\n" , argv[0]) ;
        exit(-1) ;
    }
    fd_K2A    = atoi(argv[1]) ;  // Read from KDC    File Descriptor
    fd_A2K    = atoi(argv[2]) ;  // Send to   KDC    File Descriptor
    fd_B2A    = atoi(argv[3]) ;  // Read from Basim  File Descriptor
    fd_A2B    = atoi(argv[4]) ;  // Send to   Basim  File Descriptor

    log = fopen("amal/logAmal.txt" , "w" );
    if( ! log )
    {
        fprintf( stderr , "\nAmal's  %s. Could not create my log file\n" , developerName  ) ;
        exit(-1) ;
    }

    BANNER( log ) ;
    fprintf( log , "Starting Amal\n" ) ;
    BANNER( log ) ;

    fprintf( log , "\n<readFrom KDC> FD=%d , <sendTo KDC> FD=%d , "
                   "<readFrom Basim> FD=%d , <sendTo Basim> FD=%d\n\n" , 
                   fd_K2A , fd_A2K , fd_B2A , fd_A2B );

    // Get Amal's master key with the KDC
    myKey_t  Ka ;  // Amal's master key with the KDC

    // Use  getKeyFromFile( "amal/amalKey.bin" , .... ) )
	// On failure, print "\nCould not get Amal's Masker key & IV.\n" to both  stderr and the Log file
	// and exit(-1)
	// On success, print "Amal has this Master Ka { key , IV }\n" to the Log file
	// BIO_dump the Key IV indented 4 spaces to the righ
	// BIO_dump the IV indented 4 spaces to the righ
    if (getKeyFromFile("amal/amalKey.bin", &Ka) != 1) {
        fprintf(stderr, "\nCould not get Amal's Masker key & IV.\n");
        fprintf(log, "\nCould not get Amal's Masker key & IV.\n");
        fclose(log);
        exit(-1);
    }
    fprintf(log, "Amal has this Master Ka { key , IV }\n");
    BIO_dump_indent_fp(log, Ka.key, SYMMETRIC_KEY_LEN, 4);
    fprintf( log , "\n" );
    BIO_dump_indent_fp(log, Ka.iv, INITVECTOR_LEN, 4);
    fprintf( log , "\n" );


    // Get Amal's pre-created Nonces: Na and Na2
	Nonce_t   Na , Na2; 
    fprintf( log , "Amal will use these Nonces:  Na  and Na2"  ) ;
	// Use getNonce4Amal () to get Amal's 1st and second nonces into Na and Na2, respectively
	// BIO_dump Na indented 4 spaces to the righ
    getNonce4Amal(1, Na);
    fprintf( log , "\n" );
    BIO_dump_indent_fp(log, Na, sizeof(Nonce_t), 4);
	// BIO_dump Na2 indented 4 spaces to the righ
    getNonce4Amal(2, Na2);
    fprintf( log , "\n") ;
    BIO_dump_indent_fp(log, Na2, sizeof(Nonce_t), 4);
    fprintf( log , "\n" );

    fflush( log ) ;

    //*************************************
    // Construct & Send    Message 1
    //*************************************
    BANNER( log ) ;
    fprintf( log , "         MSG1 New\n");
    BANNER( log ) ;

    char *IDa = "Amal is Hope", *IDb = "Basim is Smiley" ;
    size_t  LenMsg1 ;
    uint8_t  *msg1 = malloc(LenMsg1);
    LenMsg1 = MSG1_new( log , &msg1 , IDa , IDb , Na ) ;
    
    // Send MSG1 to KDC via the appropriate pipe
    write (fd_A2K, msg1, LenMsg1);
    fprintf( log , "Amal sent message 1 ( %lu bytes ) to the KDC with:\n    "
                   "IDa ='%s'\n    "
                   "IDb = '%s'\n" , LenMsg1 , IDa , IDb ) ;
    fprintf( log , "    Na ( %lu Bytes ) is:\n" , NONCELEN ) ;
    // BIO_dump the nonce Na
    BIO_dump_indent_fp(log, Na, sizeof(Nonce_t), 4);
    fprintf( log , "\n" );
    fflush( log ) ;

    // Deallocate any memory allocated for msg1
    free(msg1);
    
    
    //*************************************
    // Receive   &   Process Message 2
    //*************************************
	// PA-04 Part Two
    BANNER( log ) ;
    fprintf( log , "         MSG2 Receive\n");
    BANNER( log ) ;

    myKey_t Ks;
    Nonce_t KDCNa;
    size_t lentktCipher;
    uint8_t *tktCipher;

    // The way I implemented this was kinda weird. Basically MSG2_receive() does all the work
    // including decryption, and this code just prints what it got back

    MSG2_receive(log, fd_K2A, &Ka, &Ks, &IDb, &KDCNa, &lentktCipher, &tktCipher);

    fprintf(log, "Amal decrypted message 2 from the KDC into the following:\n");

    // Ks
    fprintf(log, "    Ks { Key , IV } (%lu Bytes ) is:\n", KEYSIZE);
    BIO_dump_indent_fp(log, &Ks, KEYSIZE, 4);
    fprintf(log, "\n");
    fflush(log);

    // IDb
    fprintf(log, "    IDb (%lu Bytes):", strlen(IDb) + 1);
    if (strlen(IDb) == 15 && (strncmp(IDb, "Basim is Smiley", 15) == 0))
    {
        fprintf(log, "   ..... MATCH\n");
    }
    BIO_dump_indent_fp(log, IDb, strlen(IDb) + 1, 4);
    fprintf(log, "\n");
    fflush(log);

    // Na
    fprintf(log, "    Received Copy of Na (%lu bytes):", NONCELEN);
    if (KDCNa[0] == Na[0])
        fprintf(log, "    >>>> VALID\n");
    else
        fprintf(log, "    >>>> INVALID\n");
    BIO_dump_indent_fp(log, KDCNa, NONCELEN, 4);
    fprintf(log, "\n");
    fflush(log);

    // Encrypted Ticket
    fprintf(log, "    Encrypted Ticket (%lu bytes):\n", lentktCipher);
    BIO_dump_indent_fp(log, tktCipher, lentktCipher, 4);
    fprintf(log, "\n");
    fflush(log);

    //*************************************
    // Construct & Send    Message 3
    //*************************************
	// PA-04 Part Two
    BANNER( log ) ;
    fprintf( log , "         MSG3 New\n");
    BANNER( log ) ;

    size_t LenMsg3;
    uint8_t  *msg3 = malloc(LenMsg3);

    // This is here so formatting is correct
    fprintf(log, "Amal is sending this to Basim in Message 3:\n");
    fprintf(log, "    Na2 in Message 3:\n");
    BIO_dump_indent_fp(log, Na2, NONCELEN, 4);
    fprintf(log, "\n");
    fflush(log);

    LenMsg3 = MSG3_new( log , &msg3 , lentktCipher , tktCipher , &Na2 ) ;

    // Send MSG3 to Basim
    write(fd_A2B, msg3, LenMsg3);
    fprintf(log, "Amal Sent the Message 3 ( %lu bytes ) to Basim\n\n", LenMsg3);
    fflush(log);

    free(msg3);

    //*************************************
    // Receive   & Process Message 4
    //*************************************
	// PA-04 Part Two
    BANNER( log ) ;
    fprintf( log , "         MSG4 Receive\n");
    BANNER( log ) ;

    Nonce_t rcvd_fNa2;
    Nonce_t Nb;
    MSG4_receive(log, fd_B2A, &Ks, &rcvd_fNa2, &Nb);

    Nonce_t fNa2;
    fNonce(fNa2, Na2);
    fprintf(log, "Amal is expecting back this f( Na2 ) in MSG4:\n");
    BIO_dump_indent_fp(log, &fNa2, NONCELEN, 4);
    fprintf(log, "\n");
    fflush(log);

    // rcvd_fNa2
    fprintf(log, "Basim returned the following f( Na2 )");
    if (rcvd_fNa2[0] == fNa2[0])
        fprintf(log, "   >>>> VALID\n");
    else
        fprintf(log, "   >>>> INVALID\n");
    BIO_dump_indent_fp(log, &rcvd_fNa2, NONCELEN, 4);
    fprintf(log, "\n");
    fflush(log);

    // Nb
    fprintf(log, "Amal also received this Nb :\n");
    BIO_dump_indent_fp(log, &Nb, NONCELEN, 4);
    fprintf(log, "\n");
    fflush(log);

    //*************************************
    // Construct & Send    Message 5
    //*************************************
	// PA-04 Part Two
    BANNER( log ) ;
    fprintf( log , "         MSG5 New\n");
    BANNER( log ) ;

    uint8_t *msg5 = NULL;
    size_t LenMsg5 = 0;
    Nonce_t fNb;
    fNonce(fNb, Nb);

    fprintf(log, "Amal is sending this f( Nb ) in MSG5:\n");
    BIO_dump_indent_fp(log, fNb, NONCELEN, 4);
    fprintf(log, "\n"); fflush(log);

    LenMsg5 = MSG5_new(log, &msg5, &Ks, &fNb);

    // Send MSG5 to Basim via pipe... length FIRST.
    write(fd_A2B, &LenMsg5, LENSIZE);
    write(fd_A2B, msg5, LenMsg5);
    fprintf(log, "Amal sent Message 5 ( %lu bytes ) to Basim\n", LenMsg5);
    fflush(log);

    free(msg5);

    //*************************************   
    // Final Clean-Up
    //*************************************  
end_:
    fprintf( log , "\nAmal has terminated normally. Goodbye\n" ) ;  
    fclose( log ) ;
    return 0 ;
}
